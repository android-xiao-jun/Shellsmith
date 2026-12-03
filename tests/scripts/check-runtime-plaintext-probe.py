#!/usr/bin/env python3
"""运行：python3 tests/scripts/check-runtime-plaintext-probe.py；不连接设备。"""
import importlib.util
from pathlib import Path
import shlex
import subprocess
from unittest.mock import patch

source = Path(__file__).resolve().parents[2] / "scripts/evidence/runtime_plaintext_probe.py"
spec = importlib.util.spec_from_file_location("probe", source)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

files = {
    "./renamed.data": b"dex\n039\0",
    "./compact": b"cdex001\0",
    "./quote'\n$(touch escaped).data": b"\x7fELF\x02\x01\x01\0",
    "./encrypted.dex": b"SSR1abcd",
    "./unknown.bin": b"randomxx",
    "./unreadable.so": None,
    "./bad-hash.so": b"\x7fELF\x02\x01\x01\0",
    "./reference.so": b"MSNR\0\0\0\x01",
    "./bad-reference.so": b"MSNR\0\0\0\x01",
    "./recovery.bin": b"MSRR\0\0\0\x01",
}


def result(code=0, out="", error=""):
    return subprocess.CompletedProcess([], code, out, error)


def remote(serial, package, command, timeout=60):
    args = shlex.split(command)
    if args[0] == "find":
        assert args == ["find", ".", "-type", "f", "-print0"]
        return result(out="\0".join(files) + "\0")
    path = args[-1]
    assert path in files
    if args[0] == "od":
        return result(1) if files[path] is None else result(out=files[path].hex(" "))
    if args[0] == "stat":
        if path == "./reference.so": return result(out="40\n")
        return result(out="128\n")
    assert args[0] == "sha256sum"
    return result(out="invalid" if path == "./bad-hash.so" else "a" * 64 + "  " + path)


with patch.object(probe, "run_as", side_effect=remote):
    rows = {row["path"]: row for row in probe.list_plaintext("device", "app")}
    assert rows["./renamed.data"]["format"] == "dex"
    assert rows["./compact"]["plaintext"] is True
    assert rows["./quote'\n$(touch escaped).data"]["format"] == "elf"
    assert rows["./encrypted.dex"]["plaintext"] is False
    assert rows["./unknown.bin"]["status"] == "unverified"
    assert rows["./unreadable.so"]["status"] == "unverified"
    assert rows["./bad-hash.so"]["status"] == "unverified"
    assert rows["./reference.so"]["format"] == "native_reference"
    assert rows["./reference.so"]["plaintext"] is None
    assert rows["./bad-reference.so"]["status"] == "unverified"
    assert rows["./recovery.bin"]["format"] == "recovery_state"

with patch.object(probe, "run_as", return_value=result(1, error="denied")):
    assert probe.list_plaintext("device", "app")[0]["status"] == "unverified"

command = "od -An -tx1 -N8 " + shlex.quote("./quote'\n$(touch escaped).data")
with patch.object(probe, "adb", return_value=result()) as call:
    probe.run_as("device", "app", command)
    # 模拟 adb shell 的参数重新拼接：远端 sh -c 必须收到完整的单个参数。
    assert shlex.split(" ".join(call.call_args.args[2:])) == ["run-as", "app", "sh", "-c", command]

with patch.object(probe.subprocess, "run", side_effect=subprocess.TimeoutExpired("adb", 1)):
    assert probe.list_plaintext("device", "app")[0]["status"] == "unverified"

print("明文探针：改名、内容识别、加密容器、不可读、错误摘要、特殊文件名、远端参数边界及超时检查通过")
