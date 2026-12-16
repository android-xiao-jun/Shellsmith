"""从标准资源复制指定条目，使用已验证的 API 19 库生成兼容包。"""
import json
import os
from pathlib import Path
import sys
import tempfile
from zipfile import ZipFile, ZIP_DEFLATED

DEX = "stub-classes.dex"
META = "metadata.json"
ARM = "armeabi-v7a"
LIB = "lib/armeabi-v7a/libmocikashield.so"
ABIS = {ARM, "arm64-v8a", "x86", "x86_64"}


def package(source, native, target):
    if target.resolve() in (source.resolve(), native.resolve()):
        raise ValueError("兼容包输出不能覆盖输入")
    with ZipFile(source) as archive:
        # Windows PowerShell 压缩包可能使用反斜线。只读取白名单条目，不解压到磁盘。
        entries = {}
        allowed = {DEX, META, "lib/"} | {
            f"lib/{abi}/{name}" for abi in ABIS for name in ("", "libmocikashield.so")
        }
        for entry in archive.infolist():
            name = entry.filename.replace("\\", "/")
            if name not in allowed or name in entries:
                raise ValueError(f"标准资源包含异常或重复条目: {name}")
            if name.endswith(".so") and entry.file_size == 0:
                raise ValueError(f"标准资源中的库为空: {name}")
            entries[name] = entry
        if archive.testzip() is not None:
            raise ValueError("标准资源 CRC 校验失败")
        metadata = json.loads(archive.read(entries[META]).decode("utf-8-sig"))
        abis = {name.split("/")[1] for name in entries if name.endswith(".so")}
        if (metadata.get("min_android_api") != 21 or ARM not in abis
                or set(metadata.get("supported_architectures", [])) != abis):
            raise ValueError("标准资源的 API 或 ABI 声明与实际内容不符")
        dex = archive.read(entries[DEX])
    if not dex or not native.stat().st_size:
        raise ValueError("DEX 或兼容库为空")
    metadata.update(min_android_api=19, supported_architectures=[ARM],
                    native_archive_refs=False, offline_key_provider=False,
                    xop_pvm2=False, native_so_text=False, native_so_functions=False)
    metadata.pop("xop_pvm2_format", None)
    metadata.pop("native_so_format", None)
    with tempfile.TemporaryDirectory(dir=target.parent) as directory:
        staged = Path(directory) / target.name
        with ZipFile(staged, "w", ZIP_DEFLATED) as archive:
            archive.writestr(DEX, dex)
            archive.write(native, LIB)
            archive.writestr(META, json.dumps(metadata, indent=2))
        with ZipFile(staged) as archive:
            if (sorted(archive.namelist()) != sorted([DEX, LIB, META])
                    or archive.testzip() is not None or json.loads(archive.read(META)) != metadata):
                raise ValueError("Android API 19 兼容资源校验失败")
        os.replace(staged, target)


if __name__ == "__main__":
    package(*(Path(arg) for arg in sys.argv[1:]))
