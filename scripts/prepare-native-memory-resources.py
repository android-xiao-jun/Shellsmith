#!/usr/bin/env python3
"""从已构建的包外取钥、必须内存资源生成显式 SO 内存候选，编译四 ABI 轻量桥。"""
import argparse
import json
from pathlib import Path
import platform
import subprocess
import tempfile
import zipfile

root = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser(description=__doc__)
p.add_argument("input", type=Path)
p.add_argument("output", type=Path)
p.add_argument("--sdk", type=Path, required=True)
p.add_argument("--ndk", type=Path, required=True)
args = p.parse_args()
if args.input.resolve() == args.output.resolve():
    p.error("候选不能覆盖原运行时")
host = {"Darwin": "darwin-x86_64", "Linux": "linux-x86_64", "Windows": "windows-x86_64"}[platform.system()]
clang = args.ndk / "toolchains/llvm/prebuilt" / host / "bin" / ("clang.exe" if host.startswith("windows") else "clang")
build_tools = max((args.sdk / "build-tools").iterdir(), key=lambda f: tuple(int(x) for x in f.name.split(".") if x.isdigit()))
android = args.sdk / "platforms/android-35/android.jar"
with zipfile.ZipFile(args.input) as source:
    metadata = json.loads(source.read("metadata.json"))
    if (metadata.get("runtime_protocol") != 3 or metadata.get("memory_dex_required") is not True
            or not (metadata.get("byos_remote_key") is True or metadata.get("offline_key_provider") is True)
            or metadata.get("native_so_format") != 4):
        p.error("输入须为支持 PSO4 和包外取钥的必须内存 DEX 资源")
    if b"dev.mocika.shield.NATIVE_MEMORY" not in source.read("stub-classes.dex"):
        p.error("输入 Stub 未编入 SO 内存实现，请先重建运行时")
    if b"archiveLibrary" not in source.read("stub-classes.dex"):
        p.error("输入 Stub 缺少原生归档加载入口，请先重建运行时")
    metadata.update(runtime_protocol=4, native_so_memory=True, native_archive_refs=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="native-memory-", dir=args.output.parent) as directory:
        work = Path(directory)
        classes, dex = work / "classes", work / "dex"
        classes.mkdir(); dex.mkdir()
        subprocess.run(["javac", "--release", "8", "-encoding", "UTF-8", "-d", classes,
                        root / "shield-stub/src/native-memory/java/dev/mocika/shield/memory/NativeBootstrap.java"], check=True)
        subprocess.run(["java", "-cp", build_tools / "lib/d8.jar", "com.android.tools.r8.D8",
                        "--min-api", "31", "--lib", android, "--output", dex,
                        classes / "dev/mocika/shield/memory/NativeBootstrap.class"], check=True)
        bridge_path = "assets/protector/mocika-fd-bootstrap.dex"
        additions = {bridge_path: (dex / "classes.dex").read_bytes()}
        for abi, target in [("arm64-v8a", "aarch64-linux-android31"),
                            ("armeabi-v7a", "armv7a-linux-androideabi31"),
                            ("x86", "i686-linux-android31"), ("x86_64", "x86_64-linux-android31")]:
            output = work / (abi + ".so")
            subprocess.run([clang, "--target=" + target, "-std=c11", "-shared", "-fPIC", "-O2",
                            "-fvisibility=hidden", "-Werror", "-Wall", "-Wextra",
                            "-Wl,-z,max-page-size=16384", "-Wl,-soname,libmocikafdbootstrap.so",
                            root / "shield-stub/src/native-memory/native_bootstrap.c", "-ldl", "-o", output], check=True)
            additions[f"lib/{abi}/libmocikafdbootstrap.so"] = output.read_bytes()
        if set(additions) & set(source.namelist()):
            p.error("原资源已占用内存加载桥路径")
        staged = work / "resources.zip"
        with zipfile.ZipFile(staged, "w", compression=zipfile.ZIP_DEFLATED) as out:
            for item in source.infolist():
                out.writestr(item, json.dumps(metadata, indent=2).encode() if item.filename == "metadata.json" else source.read(item))
            for name, data in additions.items():
                out.writestr(name, data)
        staged.replace(args.output)
print("已生成显式包外取钥 SO 内存候选：" + str(args.output))
