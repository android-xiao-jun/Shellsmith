#!/usr/bin/env python3
"""仅在模拟器安装独立包，验证密钥跨更新、回退、撤销和提供器重装的生命周期。"""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('provider', ROOT / 'scripts/offline-key-provider.py')
provider = importlib.util.module_from_spec(spec)
spec.loader.exec_module(provider)
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--serial', required=True)
p.add_argument('--sdk', required=True, type=Path)
p.add_argument('--keystore', required=True, type=Path)
p.add_argument('--alias', required=True)
args = p.parse_args()
if not args.serial.startswith('emulator-'):
    p.error('卸载恢复检查只允许模拟器；不会操作真机或正式提供器')
adb = [args.sdk / 'platform-tools/adb', '-s', args.serial]
tools = args.sdk / 'build-tools/35.0.0'
android = args.sdk / 'platforms/android-35/android.jar'
helper, client = 'dev.shellsmith.keylife.provider', 'dev.shellsmith.keylife'
uri = 'content://' + helper
for name in (helper, client):
    assert 'package:' + name not in provider.run([*adb, 'shell', 'pm', 'list', 'packages', name]), '测试包已存在，拒绝覆盖'
installed = set()
with tempfile.TemporaryDirectory(prefix='offline-key-life-') as directory:
    work = Path(directory)
    original = work / 'provider-original.apk'
    provider.build(original, args.keystore, args.alias, args.sdk)
    manifest = work / 'AndroidManifest.xml'
    manifest.write_text(f'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{helper}">
<uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35"/>
<application android:allowBackup="false" android:debuggable="false"><provider android:name="dev.shellsmith.offlinekeys.KeyProvider" android:authorities="{helper}" android:exported="true"/></application></manifest>''')
    def package(output, dex):
        unsigned = work / 'unsigned.apk'
        provider.run([tools / 'aapt2', 'link', '--manifest', manifest, '-I', android, '-o', unsigned])
        with zipfile.ZipFile(unsigned, 'a') as archive:
            archive.writestr('classes.dex', dex)
        provider.run([tools / 'apksigner', 'sign', '--ks', args.keystore, '--ks-key-alias', args.alias,
                      '--ks-pass', 'env:SHELLSMITH_PROVIDER_KS_PASSWORD', '--out', output, unsigned])
    helper_apk = work / 'provider.apk'
    with zipfile.ZipFile(original) as archive:
        package(helper_apk, archive.read('classes.dex'))
    source = work / 'Probe.java'
    source.write_text('''package dev.shellsmith.keylife;
public class Probe extends android.app.Instrumentation {
 public void onCreate(android.os.Bundle args) {
  super.onCreate(args); android.os.Bundle result=new android.os.Bundle();
  try {
   android.net.Uri uri=android.net.Uri.parse("URI"); boolean denied=false;
   try {
    byte[] key=getTargetContext().getContentResolver().call(uri,"fetch",args.getString("token"),null).getByteArray("ikm");
    StringBuilder hex=new StringBuilder();for(byte b:java.security.MessageDigest.getInstance("SHA-256").digest(key))hex.append(String.format("%02x",b&255));
    java.util.Arrays.fill(key,(byte)0);if(!hex.toString().equals(args.getString("digest")))throw new AssertionError("错误密钥");
   } catch(SecurityException expected){denied=true;}
   if(denied!=Boolean.parseBoolean(args.getString("denied")))throw new AssertionError("授权错误");
   try {getTargetContext().getContentResolver().call(uri,"status",args.getString("token"),null);throw new AssertionError("非管理员读取状态");}catch(SecurityException expected){}
   result.putString("stream","KEY_LIFECYCLE_OK");finish(-1,result);
  }catch(Throwable error){result.putString("stream","KEY_LIFECYCLE_FAILED "+error);finish(0,result);}
 }
}'''.replace('URI', uri))
    classes, dex = work / 'classes', work / 'dex'
    classes.mkdir(); dex.mkdir()
    provider.run(['javac', '--release', '17', '-cp', android, '-d', classes, source])
    provider.run(['jar', 'cf', work / 'classes.jar', '-C', classes, '.'])
    provider.run([tools / 'd8', '--lib', android, '--min-api', '23', '--output', dex, work / 'classes.jar'])
    manifest.write_text(f'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{client}">
<uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35"/><queries><package android:name="{helper}"/></queries>
<application android:debuggable="false"/><instrumentation android:name="{client}.Probe" android:targetPackage="{client}"/></manifest>''')
    client_apk = work / 'client.apk'
    package(client_apk, (dex / 'classes.dex').read_bytes())
    certificate = provider.run([tools / 'apksigner', 'verify', '--print-certs', client_apk])
    certificate = next(line.split(':', 1)[1].strip() for line in certificate.splitlines() if 'certificate SHA-256 digest:' in line)
    records = [(os.urandom(16).hex(), os.urandom(32)) for _ in range(2)]
    def admin(method, token, key=None):
        command = [*adb, 'shell', 'content', 'call', '--uri', uri, '--method', method, '--arg', token]
        if key is not None:
            command += ['--extra', 'package:s:' + client, '--extra', 'certificate:s:' + certificate, '--extra', 'key:s:' + key.hex()]
        result = provider.run(command, secret=True)
        assert 'ok=true' in result, '管理员操作未确认'
        return result
    def check(index, denied):
        token, key = records[index]
        result = provider.run([*adb, 'shell', 'am', 'instrument', '-w', '-e', 'token', token,
                               '-e', 'digest', hashlib.sha256(key).hexdigest(), '-e', 'denied', str(denied).lower(), client + '/.Probe'])
        assert 'KEY_LIFECYCLE_OK' in result, result
    try:
        for name, apk in ((helper, helper_apk), (client, client_apk)):
            provider.run([*adb, 'install', apk]); installed.add(name)
        admin('revoke', records[0][0]); check(0, True)
        for token, key in records:
            admin('provision', token, key)
            assert 'provisioned=true' in admin('status', token)
        check(0, False); check(1, False)
        provider.run([*adb, 'install', '-r', helper_apk])
        provider.run([*adb, 'install', '-r', client_apk])
        admin('status', records[0][0]); check(1, False); check(0, False)
        admin('revoke', records[0][0]); check(0, True); check(1, False)
        assert 'provisioned=false' in admin('status', records[0][0])
        provider.run([*adb, 'uninstall', helper]); installed.remove(helper)
        provider.run([*adb, 'install', helper_apk]); installed.add(helper)
        admin('status', records[1][0]); check(1, True)
        admin('provision', *records[1]); check(1, False)
        print('生命周期通过：双构建并存、同签覆盖保留、令牌回切、单构建撤销隔离、提供器卸载后拒绝及重新预置恢复；仅独立测试包')
    finally:
        for name in installed:
            provider.run([*adb, 'uninstall', name])
