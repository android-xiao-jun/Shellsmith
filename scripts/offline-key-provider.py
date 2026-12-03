#!/usr/bin/env python3
"""构建离线密钥提供器，并通过已授权 USB 为指定应用预置/撤销密钥。"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
URI = 'content://dev.shellsmith.offlinekeys'


def run(command, *, secret=False, env=None):
    try:
        result = subprocess.run([str(x) for x in command], capture_output=True, text=True, env=env, timeout=180)
    except subprocess.TimeoutExpired:
        raise RuntimeError('设备密钥操作超时（参数与密钥已隐藏）') from None
    if result.returncode:
        raise RuntimeError('设备密钥操作失败（参数与密钥已隐藏）' if secret else result.stdout + result.stderr)
    return result.stdout + result.stderr


def build(output, keystore, alias, sdk):
    tools = sdk / 'build-tools/35.0.0'
    android = sdk / 'platforms/android-35/android.jar'
    with tempfile.TemporaryDirectory(prefix='offline-provider-') as temporary:
        work = Path(temporary)
        classes, dex = work / 'classes', work / 'dex'
        classes.mkdir(); dex.mkdir()
        source = ROOT / 'tools/offline-key-provider'
        run(['javac', '--release', '17', '-cp', android, '-d', classes, source / 'KeyProvider.java'])
        run(['jar', 'cf', work / 'classes.jar', '-C', classes, '.'])
        run([tools / 'd8', '--lib', android, '--min-api', '23', '--output', dex, work / 'classes.jar'])
        apk = work / 'provider.apk'
        run([tools / 'aapt2', 'link', '--manifest', source / 'AndroidManifest.xml', '-I', android, '-o', apk])
        with zipfile.ZipFile(apk, 'a') as archive:
            archive.write(dex / 'classes.dex', 'classes.dex')
        run([tools / 'apksigner', 'sign', '--ks', keystore, '--ks-key-alias', alias,
             '--ks-pass', 'env:SHELLSMITH_PROVIDER_KS_PASSWORD', '--out', output, apk])


def read_record(record_path):
    record = json.loads(record_path.read_text())
    if record.get('schema_version') != 1:
        raise ValueError('密钥记录版本无效')
    patterns = {'package': r'[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+',
                'token': r'[A-Za-z0-9_-]{1,256}', 'certificate_sha256': r'[a-fA-F0-9]{64}',
                'ikm_hex': r'[a-fA-F0-9]{64}'}
    for field, pattern in patterns.items():
        if not isinstance(record.get(field), str) or not re.fullmatch(pattern, record[field]):
            raise ValueError('密钥记录字段无效：' + field)
    return record


def provision(record_path, serial, provider_apk, sdk):
    record = read_record(record_path)
    aapt = sdk / 'build-tools/35.0.0/aapt2'
    badging = run([aapt, 'dump', 'badging', provider_apk])
    manifest = run([aapt, 'dump', 'xmltree', '--file', 'AndroidManifest.xml', provider_apk])
    if (not re.search(r"^package: name='dev\.shellsmith\.offlinekeys'", badging, re.M)
            or not re.search(r'android:authorities[^\n]*"dev\.shellsmith\.offlinekeys"', manifest)):
        raise ValueError('提供器 APK 的包名或 authority 不匹配，未交付密钥')
    adb = [sdk / 'platform-tools/adb', '-s', serial]
    # 本机审核过的 APK 安装成功后才交付秘密；签名冲突或 authority 被占用会停止。
    run([*adb, 'install', '-r', provider_apk])
    output = run([*adb, 'shell', 'content', 'call', '--uri', URI, '--method', 'provision',
                  '--arg', record['token'], '--extra', 'package:s:' + record['package'],
                  '--extra', 'certificate:s:' + record['certificate_sha256'],
                  '--extra', 'key:s:' + record['ikm_hex']], secret=True)
    if 'ok=true' not in output:
        raise RuntimeError('提供器未确认密钥预置；错误详情已隐藏')
    print('已预置设备密钥：' + record['package'])


def manage(method, record_path, serial, sdk):
    record = read_record(record_path)
    output = run([sdk / 'platform-tools/adb', '-s', serial, 'shell', 'content', 'call',
                  '--uri', URI, '--method', method, '--arg', record['token']], secret=True)
    if 'ok=true' not in output:
        raise RuntimeError('提供器未确认操作；错误详情已隐藏')
    print(('已撤销：' if method == 'revoke' else
           '已预置：' if 'provisioned=true' in output else '未预置：') + record['package'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, default=os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT'))
    sub = parser.add_subparsers(dest='command', required=True)
    compile_parser = sub.add_parser('build')
    compile_parser.add_argument('--output', type=Path, required=True)
    compile_parser.add_argument('--keystore', type=Path, required=True)
    compile_parser.add_argument('--alias', required=True)
    prepare = sub.add_parser('provision')
    prepare.add_argument('--record', type=Path, required=True)
    prepare.add_argument('--serial', required=True)
    prepare.add_argument('--provider-apk', type=Path, required=True)
    for name in ('status', 'revoke'):
        command = sub.add_parser(name)
        command.add_argument('--record', type=Path, required=True)
        command.add_argument('--serial', required=True)
    args = parser.parse_args()
    if not args.sdk:
        parser.error('需要 --sdk 或 ANDROID_HOME')
    if args.command == 'build':
        build(args.output, args.keystore, args.alias, args.sdk)
    elif args.command == 'provision':
        provision(args.record, args.serial, args.provider_apk, args.sdk)
    else:
        manage(args.command, args.record, args.serial, args.sdk)


if __name__ == '__main__':
    main()
