#!/usr/bin/env python3
"""提供器命令超时和失败时不得把命令参数中的密钥放进异常或回溯。"""
import importlib.util
from pathlib import Path
import subprocess
import traceback
from unittest.mock import patch

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('provider', root / 'scripts/offline-key-provider.py')
provider = importlib.util.module_from_spec(spec)
spec.loader.exec_module(provider)
secret = '仅用于检查错误输出的测试密钥'
command = ['adb', 'shell', 'content', 'call', '--extra', 'key:s:' + secret]
for outcome in (subprocess.TimeoutExpired(command, 180), subprocess.CompletedProcess(command, 1, secret, secret)):
    with patch.object(provider.subprocess, 'run', side_effect=outcome if isinstance(outcome, Exception) else None,
                      return_value=outcome):
        try:
            provider.run(command, secret=True)
            raise AssertionError('错误没有上抛')
        except RuntimeError as error:
            assert secret not in str(error)
            assert secret not in ''.join(traceback.format_exception(type(error), error, error.__traceback__))
print('密钥命令失败与超时输出脱敏检查通过')
