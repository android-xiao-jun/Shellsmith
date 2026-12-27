"""用发布包中的 shield 和专用测试证书生成对照产物。"""
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import zipfile

from catalog import DATA, ROOT, MIB, digest, fetch, reserve

BUNDLE = Path(os.environ["LAB_BUNDLE"]).resolve()
CLI = BUNDLE / "bin/shield"
RES = BUNDLE / "resources/resources.zip"
SIGNER = BUNDLE / "lib/apksigner.jar"
SDK = Path(os.getenv("ANDROID_HOME") or os.getenv("ANDROID_SDK_ROOT") or
           Path(shutil.which("adb") or "/missing/platform-tools/adb").resolve().parents[1])
TOOLS = SDK / "build-tools/35.0.0"
KEY = DATA / "lab.p12"
PASS = DATA / "lab.pass"


class BuildError(RuntimeError):
    """只将固定分类传给分片，不带命令参数或应用输出。"""


def build_reason(output):
    for marker, reason in (("不受支持的 ABI", "不支持的架构"), ("未找到DEX", "无 DEX"),
                           ("unbound prefix", "清单命名空间"),
                           ("incompatible with attribute version", "清单整数格式"),
                           ("attribute once", "清单自定义属性"),
                           ("failed processing manifest", "清单重打包"),
                           ("缺少界面保护工具", "构建工具缺失"), ("Sugar ORM 模型索引", "数据库模型索引")):
        if marker in output:
            return reason
    return "构建命令失败"


def run(*args, timeout=90, env=None):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                       errors="replace", timeout=timeout, env=env, cwd=ROOT)
    if p.returncode:
        if args[0] == CLI:
            raise BuildError(build_reason(p.stdout + p.stderr))
        raise RuntimeError(f"{Path(args[0]).name} 退出码 {p.returncode}")
    return p.stdout


def key():
    if not KEY.exists():
        if not PASS.exists():
            with PASS.open("x") as fp:
                fp.write(secrets.token_hex(24))
        run("keytool", "-genkeypair", "-noprompt", "-keystore", KEY, "-storetype", "PKCS12",
            "-alias", "lab", "-keyalg", "RSA", "-keysize", "2048", "-validity", "3650",
            "-storepass:env", "LAB_PASS", "-dname", "CN=Shellsmith Lab Test Only",
            env={**os.environ, "LAB_PASS": PASS.read_text()})
    return digest(KEY)


def verify(apk):
    out = run("java", "-jar", SIGNER, "verify", "--print-certs", apk)
    certs = set(re.findall(r"certificate sha-256 digest: ([a-f0-9]{64})", out.lower()))
    if len(certs) != 1:
        raise ValueError("无法确定唯一 APK 签名证书")
    return certs.pop()


def sign(src, out):
    run("java", "-jar", SIGNER, "sign", "--ks", KEY, "--ks-key-alias", "lab",
        "--ks-pass", "env:LAB_PASS", "--v4-signing-enabled", "false", "--out", out, src,
        env={**os.environ, "LAB_PASS": PASS.read_text()})
    return verify(out)


def inspect(apk, row):
    badging = run(TOOLS / "aapt2", "dump", "badging", apk)
    ident = re.search(r"^package: name='([^']+)' versionCode='(\d+)'", badging, re.M)
    if not ident or ident.groups() != (row["package"], str(row["version"])):
        raise ValueError("包名或版本与索引不一致")
    launch = re.search(r"^launchable-activity: name='([a-zA-Z0-9_.$]+)'", badging, re.M)
    with zipfile.ZipFile(apk) as z:
        files = z.namelist()
        if sum(i.file_size for i in z.infolist()) > 1024 * MIB:
            raise ValueError("解压体积超出实验限制")
    return dict(activity=launch[1] if launch else None,
                dex=sum(bool(re.fullmatch(r"classes\d*\.dex", n)) for n in files),
                so=sum(n.startswith("lib/") and n.endswith(".so") for n in files),
                flutter=any(n.endswith("/libflutter.so") for n in files))


def protect(baseline, unsigned, *, env=None):
    run(CLI, "protect", "--input", baseline, "--output", unsigned, "--resources", RES,
        "--apktool", BUNDLE / "lib/apktool.jar", "--apksigner", SIGNER,
        "--profile", "compat", "--json", timeout=600, env=env)


def build(row, dest, result):
    result["stage"] = "下载"
    original = fetch(row)
    result["stage"] = "原包验证"
    result.update(inspect(original, row))
    cert = verify(original)
    if row["signers"] and cert not in row["signers"]:
        raise ValueError("原包证书与签名索引不一致")
    result["original_cert"] = cert
    reserve(256 * MIB + row["file"]["size"] * 8)
    dest.mkdir(parents=True, exist_ok=False)
    baseline, final = dest / "baseline.apk", dest / "protected.apk"
    result["stage"] = "重签"
    test_cert = sign(original, baseline)
    result["test_cert"] = test_cert
    result["baseline"] = digest(baseline)
    result["stage"] = "加固"
    home = DATA / "cli-home"
    home.mkdir(exist_ok=True)
    isolated = {**os.environ, "HOME": str(home), "XDG_DATA_HOME": str(home / "data"),
                "XDG_CACHE_HOME": str(home / "cache")}
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        unsigned = Path(tmp) / "unsigned.apk"
        started = time.monotonic()
        protect(baseline, unsigned, env=isolated)
        result["protect_ms"] = round(1000 * (time.monotonic() - started))
        result["stage"] = "产物验证"
        started = time.monotonic()
        if sign(unsigned, final) != test_cert:
            raise ValueError("对照签名不一致")
        result["sign_verify_ms"] = round(1000 * (time.monotonic() - started))
    # apksigner 的警告可能先写入标准输出，CLI 在最后一行返回检查结果。
    output = run(CLI, "check-apk", final, "--apksigner", SIGNER, env=isolated)
    status = json.loads(output.strip().rpartition("\n")[2])
    if (not isinstance(status, dict) or status.get("already_protected") is not True
            or status.get("is_signed") is not True or status.get("error")):
        raise ValueError("shield 未确认已签名的加固产物")
    run(TOOLS / "zipalign", "-c", "-P", "16", "4", final)
    if inspect(final, row)["activity"] != result["activity"]:
        raise ValueError("启动入口发生改变")
    result.update(stage="产物通过", protected=digest(final), size=final.stat().st_size)
