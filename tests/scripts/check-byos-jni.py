#!/usr/bin/env python3
"""在 make build-byos 后运行：ANDROID_HOME=/path/to/sdk python3 tests/scripts/check-byos-jni.py。

使用真实 R8 证明缺少 ab 保留规则会被构建拦截，修复后的规则可以通过。
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[2]
built = root / 'shield-stub/build-byos'
sdk = Path(os.environ.get('ANDROID_HOME') or os.environ['ANDROID_SDK_ROOT'])
rules = (root / 'shield-stub/proguard-rules.pro').read_text(encoding='utf-8')
keep = '    static native byte[] ab(java.lang.String, byte[]);\n'
assert rules.count(keep) == 1
with tempfile.TemporaryDirectory(prefix='byos-jni-') as directory:
    stage = Path(directory)
    (stage / 'shield-stub').mkdir()
    build = stage / 'build'
    (build / 'outputs/aar').mkdir(parents=True)
    (build / 'outputs/aar/shield-stub-release.aar').symlink_to(
        built / 'outputs/aar/shield-stub-release.aar')
    (build / 'byos-dependencies').symlink_to(built / 'byos-dependencies', target_is_directory=True)
    for broken in (True, False):
        (stage / 'shield-stub/proguard-rules.pro').write_text(
            rules.replace(keep, '') if broken else rules, encoding='utf-8')
        result = subprocess.run(
            [sys.executable, str(root / 'scripts/prepare-byos-runtime.py'), str(stage), str(build), str(sdk)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if broken:
            assert result.returncode != 0 and '固定 JNI 入口被删除或重命名：ab' in result.stdout, result.stdout
        else:
            assert result.returncode == 0, result.stdout
        print('通过：' + ('旧规则被拦截' if broken else '修复后的 JNI 映射通过'))
