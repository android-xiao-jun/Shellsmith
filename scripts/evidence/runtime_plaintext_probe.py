#!/usr/bin/env python3
"""采样应用私有目录中的明文 DEX/assets/SO 以及启动/PSS 数据。

要求测试包可调试（run-as 可用），否则记录未验证。按内容识别 DEX/ELF 和已知
加密容器；未命中文件头不证明其他数据没有明文。该脚本不做内存提取攻击。
"""

from __future__ import annotations


import argparse
import json
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def adb(serial: str, *args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    command = ["adb", "-s", serial, *args]
    try:
        return subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return subprocess.CompletedProcess(command, 1, "", "采样命令无法执行或超时")


def run_as(serial: str, package: str, command: str, timeout: int = 60):
    # adb shell 会重新拼接参数，须保留远端 sh -c 的单个命令边界。
    return adb(serial, "shell", "run-as", shlex.quote(package), "sh", "-c", shlex.quote(command), timeout=timeout)


def list_plaintext(serial: str, package: str) -> list[dict]:
    command = "find . -type f -print0"
    found = run_as(serial, package, command)
    if found.returncode != 0:
        return [{"status": "unverified", "error": found.stderr.strip() or "run-as failed"}]
    results = []
    # ponytail: 逐文件采样有 O(n) 次 adb 往返；大目录实测过慢时再批量读取元数据。
    for path in sorted(set(found.stdout.rstrip('\0').split('\0')) - {""}):
        quoted = shlex.quote(path)
        head = run_as(serial, package, f"od -An -tx1 -N8 {quoted}")
        try:
            header = bytes.fromhex(head.stdout) if head.returncode == 0 else None
        except ValueError:
            header = None
        if header is None:
            results.append({"path": path, "status": "unverified", "error": "文件头不可读"})
            continue
        kind = "unknown"
        if len(header) == 8 and header[:4] in (b"dex\n", b"cdex") and header[4:7].isdigit() and header[7] == 0:
            kind = "dex"
        elif header.startswith(b"\x7fELF"):
            kind = "elf"
        elif header[:4] in (b"SSR1", b"PAS1", b"RTA1", b"PSO2", b"PSOK", b"DEXB"):
            kind = "encrypted_container"
        elif header == b"MSNR\0\0\0\x01":
            kind = "native_reference"
        elif header == b"MSRR\0\0\0\x01":
            kind = "recovery_state"
        if kind == "unknown" and Path(path).suffix not in (".dex", ".so", ".rtap", ".txt", ".bin"):
            continue
        stat = run_as(serial, package, f"stat -c '%s' {quoted}")
        digest = run_as(serial, package, f"sha256sum {quoted}")
        size = None
        if stat.returncode == 0 and stat.stdout.strip().isdigit():
            size = int(stat.stdout.strip())
        if kind == "native_reference" and size != 40:
            kind = "unknown"
        words = digest.stdout.split()
        sha256 = words[0] if digest.returncode == 0 and words and re.fullmatch(r"[0-9a-fA-F]{64}", words[0]) else None
        results.append(
            {
                "path": path,
                "format": kind,
                "plaintext": True if kind in ("dex", "elf") else False if kind == "encrypted_container" else None,
                "status": "sampled" if size is not None and sha256 and kind != "unknown" else "unverified",
                "size_bytes": size,
                "sha256": sha256,
            }
        )
    return results


def pss(serial: str, package: str) -> int | None:
    result = adb(serial, "shell", "dumpsys", "meminfo", package)
    if result.returncode != 0:
        return None
    match = re.search(r"TOTAL PSS:\s*(\d+)", result.stdout)
    if match:
        return int(match.group(1))
    match = re.search(r"TOTAL\s+(\d+)", result.stdout)
    return int(match.group(1)) if match else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--package", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--activity", help="可选：启动 Activity，例如 .MainActivity")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    if args.dry_run:
        payload = {
            "schema_version": 1,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "dry_run": True,
            "package": args.package,
            "activity": args.activity,
        }
        output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(output)
        return 0

    startup_ms = None
    if args.activity:
        adb(args.serial, "shell", "am", "force-stop", args.package)
        started = adb(
            args.serial,
            "shell",
            "am",
            "start",
            "-W",
            "-n",
            f"{args.package}/{args.activity}",
        )
        match = re.search(r"TotalTime:\s*(\d+)", started.stdout)
        if match:
            startup_ms = int(match.group(1))

    payload = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "package": args.package,
        "serial": args.serial,
        "startup_total_time_ms": startup_ms,
        "pss_kb": pss(args.serial, args.package),
        "plaintext_files": list_plaintext(args.serial, args.package),
    }
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
