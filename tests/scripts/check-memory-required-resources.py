#!/usr/bin/env python3
"""候选构建必须保留原载荷、BYOS 能力和原资源；失败不得覆盖旧产物。"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

root = Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    source, output = work / "source.zip", work / "required.zip"
    for byos in (False, True):
        metadata = {"runtime_protocol": 2, "memory_dex": False, "min_android_api": 24,
                    "byos_remote_key": byos, "risk_events_v1": byos, "stub_component_factory": "probe.Factory"}
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("metadata.json", json.dumps(metadata))
            archive.writestr("stub-classes.dex", b"unaltered-dex")
        original = source.read_bytes()
        subprocess.run([sys.executable, root / "scripts/prepare-memory-required-resources.py", source, output], check=True, capture_output=True)
        assert source.read_bytes() == original
        with zipfile.ZipFile(output) as archive:
            actual = json.loads(archive.read("metadata.json"))
            assert actual["memory_dex_required"] and actual["memory_dex"] and actual["runtime_protocol"] == 3
            assert actual["min_android_api"] == 31 and actual["byos_remote_key"] == byos and actual["risk_events_v1"] == byos
            assert archive.read("stub-classes.dex") == b"unaltered-dex"
    previous = output.read_bytes()
    source.write_bytes(b"invalid zip")
    assert subprocess.run([sys.executable, root / "scripts/prepare-memory-required-resources.py", source, output], capture_output=True).returncode != 0
    assert output.read_bytes() == previous
print("必须内存资源：载荷、BYOS 能力、最低系统和失败保留旧产物检查通过")
