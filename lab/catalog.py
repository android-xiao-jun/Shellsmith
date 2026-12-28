"""只下载固定清单中的 F-Droid 原包，校验长度与摘要。"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ["LAB_DATA"]).resolve()
MIB = 1 << 20
MIRRORS = (
    "https://ftp.fau.de/fdroid/repo",
    "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo",
    "https://f-droid.org/repo",
    "https://f-droid.org/archive",
)
PACKAGE = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+")


def save(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(f.name, path)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def reserve(size):
    if shutil.disk_usage(DATA).free < 2048 * MIB + size:
        raise OSError("剩余空间不足，需为系统保留 2 GiB")


def check(path, spec):
    if spec["size"] != path.stat().st_size or digest(path) != spec["sha256"]:
        raise ValueError(f"{path.name} 长度或 SHA-256 不符")


def get(url, path, limit):
    reserve(limit)
    subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--connect-timeout", "7",
                    "--max-time", "180", "--max-filesize", str(limit), "-o", path, url],
                   check=True, timeout=190)


def fetch(row):
    f = row["file"]
    dest = DATA / "apk" / (f["sha256"] + ".apk")
    if dest.exists():
        check(dest, f)
        return dest
    dest.parent.mkdir(exist_ok=True)
    for mirror in MIRRORS:
        try:
            with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
                temp = Path(tmp) / "sample.apk"
                get(mirror + f["name"], temp, f["size"])
                check(temp, f)
                temp.replace(dest)
                return dest
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            print(mirror, type(e).__name__, flush=True)
    raise RuntimeError(f["name"] + " 下载或校验失败")
