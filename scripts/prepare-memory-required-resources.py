#!/usr/bin/env python3
"""从已构建运行时生成显式的必须内存加载候选，不修改原资源。"""
import argparse
import json
from pathlib import Path
import tempfile
import zipfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("input", type=Path)
parser.add_argument("output", type=Path)
parser.add_argument("--component-factory")
args = parser.parse_args()
if args.input.resolve() == args.output.resolve():
    parser.error("候选输出不能覆盖原资源")
with zipfile.ZipFile(args.input) as source:
    metadata = json.loads(source.read("metadata.json"))
    factory = args.component_factory or metadata.get("stub_component_factory")
    if not factory:
        parser.error("缺少内存组件工厂")
    metadata.update(runtime_protocol=3, memory_dex=True, memory_dex_required=True,
                    memory_dex_min_api=31, min_android_api=31, stub_component_factory=factory)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=args.output.parent, delete=False) as staged:
            temporary = Path(staged.name)
            with zipfile.ZipFile(staged, "w") as output:
                for entry in source.infolist():
                    output.writestr(entry, json.dumps(metadata, indent=2).encode() if entry.filename == "metadata.json" else source.read(entry))
        temporary.replace(args.output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
print("已生成必须内存候选：" + str(args.output))
