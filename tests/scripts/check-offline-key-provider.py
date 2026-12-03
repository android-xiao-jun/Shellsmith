#!/usr/bin/env python3
"""在指定设备验证真实 Keystore 提供器：未预置、错误证书、正确应用和越权调用。"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('offline_provider', ROOT / 'scripts/offline-key-provider.py')
provider = importlib.util.module_from_spec(spec)
spec.loader.exec_module(provider)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--serial', required=True)
parser.add_argument('--sdk', type=Path, default=os.environ.get('ANDROID_HOME'))
parser.add_argument('--keystore', type=Path, required=True)
parser.add_argument('--alias', required=True)
args = parser.parse_args()
sdk, tools = args.sdk, args.sdk / 'build-tools/35.0.0'
adb = [sdk / 'platform-tools/adb', '-s', args.serial]
package = 'dev.shellsmith.offlineprobe'
with tempfile.TemporaryDirectory(prefix='offline-key-check-') as temporary:
    work = Path(temporary)
    helper = work / 'provider.apk'
    provider.build(helper, args.keystore, args.alias, sdk)
    classes, dex = work / 'classes', work / 'dex'
    classes.mkdir(); dex.mkdir()
    source = work / 'Probe.java'
    source.write_text('''package dev.shellsmith.offlineprobe;
public final class Probe extends android.app.Instrumentation {
    @Override public void onCreate(android.os.Bundle args) {
        super.onCreate(args);android.os.Bundle report=new android.os.Bundle();
        try {
            android.content.Context context=getTargetContext();
            android.net.Uri uri=android.net.Uri.parse("content://dev.shellsmith.offlinekeys");
            boolean denied=false;
            try {
                byte[] key=context.getContentResolver().call(uri,"fetch",args.getString("token"),null).getByteArray("ikm");
                StringBuilder digest=new StringBuilder();
                for(byte value:java.security.MessageDigest.getInstance("SHA-256").digest(key))digest.append(String.format("%02x",value&255));
                java.util.Arrays.fill(key,(byte)0);
                if(!digest.toString().equals(args.getString("digest")))throw new AssertionError("返回了错误密钥");
            } catch(SecurityException expected) { denied=true; }
            if(denied!=Boolean.parseBoolean(args.getString("denied")))throw new AssertionError("授权判定错误");
            try { context.getContentResolver().call(uri,"provision",args.getString("token"),new android.os.Bundle());throw new AssertionError("非管理员获准预置"); }
            catch(SecurityException expected) {}
            report.putString("stream","OFFLINE_PROVIDER_OK");finish(-1,report);
        } catch(Throwable error) {report.putString("stream","OFFLINE_PROVIDER_FAILED "+error);finish(0,report);}
    }
}''')
    android = sdk / 'platforms/android-35/android.jar'
    provider.run(['javac', '--release', '17', '-cp', android, '-d', classes, source])
    provider.run(['jar', 'cf', work / 'classes.jar', '-C', classes, '.'])
    provider.run([tools / 'd8', '--lib', android, '--min-api', '23', '--output', dex, work / 'classes.jar'])
    manifest = work / 'AndroidManifest.xml'
    manifest.write_text(f'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}">
<uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35"/>
<queries><package android:name="dev.shellsmith.offlinekeys"/></queries>
<application android:allowBackup="false" android:debuggable="false"/>
<instrumentation android:name="{package}.Probe" android:targetPackage="{package}"/>
</manifest>''')
    unsigned, apk = work / 'unsigned.apk', work / 'probe.apk'
    provider.run([tools / 'aapt2', 'link', '--manifest', manifest, '-I', android, '-o', unsigned])
    with zipfile.ZipFile(unsigned, 'a') as archive:
        archive.write(dex / 'classes.dex', 'classes.dex')
    provider.run([tools / 'apksigner', 'sign', '--ks', args.keystore, '--ks-key-alias', args.alias,
                  '--ks-pass', 'env:SHELLSMITH_PROVIDER_KS_PASSWORD', '--out', apk, unsigned])
    certificate = provider.run([tools / 'apksigner', 'verify', '--print-certs', apk])
    certificate = next(line.split(':', 1)[1].strip() for line in certificate.splitlines() if 'certificate SHA-256 digest:' in line)
    provider.run([*adb, 'install', '-r', helper]); provider.run([*adb, 'install', '-r', apk])
    key, token = os.urandom(32), os.urandom(16).hex()
    digest = hashlib.sha256(key).hexdigest()
    # 管理员先显式激活提供器；部分厂商不会让业务进程启动从未运行的提供器。
    provider.run([*adb, 'shell', 'content', 'call', '--uri', provider.URI, '--method', 'revoke', '--arg', token])
    def check(denied):
        result = provider.run([*adb, 'shell', 'am', 'instrument', '-w', '-e', 'token', token,
                               '-e', 'digest', digest, '-e', 'denied', str(denied).lower(), package + '/.Probe'])
        assert 'OFFLINE_PROVIDER_OK' in result, result
    check(True)
    record = {'schema_version': 1, 'package': package, 'certificate_sha256': '00' * 32,
              'token': token, 'ikm_hex': key.hex()}
    path = work / 'record.json'; path.write_text(json.dumps(record)); path.chmod(0o600)
    try:
        provider.provision(path, args.serial, apk, sdk)
        raise AssertionError('错误提供器 APK 未被拒绝')
    except ValueError:
        pass
    provider.provision(path, args.serial, helper, sdk); check(True)
    record['package'] = 'dev.shellsmith.otherapp'
    record['certificate_sha256'] = certificate
    path.write_text(json.dumps(record))
    provider.provision(path, args.serial, helper, sdk); check(True)
    record['package'] = package
    record['certificate_sha256'] = certificate
    path.write_text(json.dumps(record))
    provider.provision(path, args.serial, helper, sdk); check(False)
    output = provider.run([*adb, 'shell', 'content', 'call', '--uri', provider.URI, '--method', 'revoke', '--arg', token])
    assert 'ok=true' in output
    check(True)
    print('真实设备包外密钥检查通过：未预置拒绝、错误证书/包名拒绝、正确签名取钥、非管理员预置拒绝、撤销后拒绝')
