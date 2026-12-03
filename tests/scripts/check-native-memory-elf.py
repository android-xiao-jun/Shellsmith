#!/usr/bin/env python3
"""编译真实共享解析器和最小断言检查；可额外规范化一个本地测试 ELF。"""
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory() as directory:
    subprocess.run(["javac", "--release", "17", "-d", directory,
                    root / "shield-stub/src/main/java/dev/mocika/shield/loader/ElfMemoryLayout.java",
                    root / "tests/java/com/yqsh/protector/packer/NativeMemoryElfCheck.java"], check=True)
    subprocess.run(["java", "-ea", "-cp", directory,
                    "com.yqsh.protector.packer.NativeMemoryElfCheck", *sys.argv[1:]], check=True)
