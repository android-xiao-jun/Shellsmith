#!/usr/bin/env python3
"""构建独立音频中断探针；指定模拟器时验证前台焦点、保持时长及重复运行。"""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import zipfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--sdk', type=Path, required=True)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--serial', help='自检只允许模拟器；省略时仅构建')
p.add_argument('--repeat', type=int, default=5)
args = p.parse_args()
if args.serial and not args.serial.startswith('emulator-'):
    p.error('自动安装/卸载自检仅允许模拟器')
if not 1 <= args.repeat <= 20:
    p.error('重复次数必须在 1 到 20 之间')
w = args.output.resolve()
w.mkdir(parents=True, exist_ok=True)
tools = args.sdk / 'build-tools/35.0.0'
android = args.sdk / 'platforms/android-35/android.jar'
package = 'dev.shellsmith.audiofocuscheck'
env = dict(os.environ, SHELLSMITH_FOCUS_STORE='android')
def run(command):
    argv = list(map(str, command))
    if len(argv) > 4 and Path(argv[0]).name == 'adb' and argv[3] == 'shell':
        argv = argv[:4] + [shlex.join(argv[4:])]
    result = subprocess.run(argv, capture_output=True, text=True,
                            check=True, timeout=120, env=env)
    return result.stdout

source = w / 'FocusProbe.java'
source.write_text('''package dev.shellsmith.audiofocuscheck;
public final class FocusProbe extends android.app.Activity {
 private static java.util.concurrent.CountDownLatch completed;
 private static volatile int result;
 private static volatile long heldMillis;
 private static long holdMillis;
 private android.media.AudioManager manager;
 private android.media.AudioFocusRequest request;
 public void onCreate(android.os.Bundle state) {
  super.onCreate(state);android.widget.TextView text=new android.widget.TextView(this);
  text.setText("音频中断测试");setContentView(text);
 }
 public void onWindowFocusChanged(boolean focused) {
  super.onWindowFocusChanged(focused);
  if(!focused || request!=null)return;
  manager=(android.media.AudioManager)getSystemService(AUDIO_SERVICE);
  request=new android.media.AudioFocusRequest.Builder(android.media.AudioManager.AUDIOFOCUS_GAIN_TRANSIENT)
   .setAudioAttributes(new android.media.AudioAttributes.Builder().setUsage(android.media.AudioAttributes.USAGE_VOICE_COMMUNICATION).setContentType(android.media.AudioAttributes.CONTENT_TYPE_SPEECH).build())
   .setOnAudioFocusChangeListener(change->{}).build();
  result=manager.requestAudioFocus(request);
  long start=android.os.SystemClock.elapsedRealtime();
  new android.os.Handler(getMainLooper()).postDelayed(()->{
   manager.abandonAudioFocusRequest(request);
   heldMillis=android.os.SystemClock.elapsedRealtime()-start;
   finish();completed.countDown();
  },holdMillis);
 }
 public static final class Runner extends android.app.Instrumentation {
  private android.os.Bundle parameters;
  public void onCreate(android.os.Bundle arguments){super.onCreate(arguments);parameters=arguments;start();}
  public void onStart() {
   android.os.Bundle report=new android.os.Bundle();
   try {
    holdMillis=Long.parseLong(parameters.getString("hold_ms","3000"));
    if(holdMillis<100 || holdMillis>10000)throw new IllegalArgumentException("保持时间越界");
    completed=new java.util.concurrent.CountDownLatch(1);result=-1;heldMillis=0;
    android.content.Intent intent=new android.content.Intent(getTargetContext(),FocusProbe.class);
    intent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
    android.app.Activity activity=startActivitySync(intent);
    if(!completed.await(holdMillis+10000,java.util.concurrent.TimeUnit.MILLISECONDS)){
     runOnMainSync(()->activity.finish());throw new AssertionError("未收到焦点阶段完成信号");
    }
    if(result!=android.media.AudioManager.AUDIOFOCUS_REQUEST_GRANTED || heldMillis<holdMillis)
     throw new AssertionError("焦点未取得或保持时间不足");
    report.putInt("request_result",result);report.putLong("held_ms",heldMillis);
    report.putString("stream","AUDIO_FOCUS_PROBE_OK");finish(-1,report);
   }catch(Throwable error){report.putString("stream","AUDIO_FOCUS_PROBE_FAILED "+error);finish(0,report);}
  }
 }
}''')
classes, dex = w / 'classes', w / 'dex'
classes.mkdir(exist_ok=True); dex.mkdir(exist_ok=True)
run(['javac', '--release', '17', '-encoding', 'UTF-8', '-cp', android, '-d', classes, source])
run(['jar', 'cf', w / 'classes.jar', '-C', classes, '.'])
run([tools / 'd8', '--lib', android, '--min-api', '26', '--output', dex, w / 'classes.jar'])
manifest = w / 'AndroidManifest.xml'
manifest.write_text(f'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}">
<uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/>
<application android:allowBackup="false" android:label="音频中断测试"><activity android:name=".FocusProbe" android:exported="true"/></application>
<instrumentation android:name="{package}.FocusProbe$Runner" android:targetPackage="{package}"/>
</manifest>''')
run([tools / 'aapt2', 'link', '--manifest', manifest, '-I', android, '-o', w / 'unsigned.apk'])
with zipfile.ZipFile(w / 'unsigned.apk', 'a') as z:
    z.write(dex / 'classes.dex', 'classes.dex')
apk = w / 'audio-focus-probe.apk'
run([tools / 'apksigner', 'sign', '--ks', Path.home() / '.android/debug.keystore',
     '--ks-key-alias', 'androiddebugkey', '--ks-pass', 'env:SHELLSMITH_FOCUS_STORE',
     '--key-pass', 'env:SHELLSMITH_FOCUS_STORE', '--out', apk, w / 'unsigned.apk'])
run([tools / 'apksigner', 'verify', apk])
report = {'status': 'built', 'package': package, 'rows': [],
          'scope': '独立焦点探针自检，不代表业务录音或电话中断通过'}
if args.serial:
    adb = [args.sdk / 'platform-tools/adb', '-s', args.serial]
    packages = run([*adb, 'shell', 'pm', 'list', 'packages', package])
    assert ('package:' + package) not in packages, '独立测试包已存在，拒绝覆盖或卸载'
    installed = False
    try:
        run([*adb, 'install', apk]); installed = True
        for i in range(args.repeat):
            result = run([*adb, 'shell', 'am', 'instrument', '-r', '-w', '-e', 'hold_ms', '500',
                          package + '/.FocusProbe$Runner'])
            (w / ('run-' + str(i) + '.log')).write_text(result)
            assert 'AUDIO_FOCUS_PROBE_OK' in result and 'INSTRUMENTATION_CODE: -1' in result
            report['rows'].append({'index': i, 'status': 'passed'})
            (w / 'check.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
        report['status'] = 'passed'
    except BaseException:
        report['status'] = 'failed'; raise
    finally:
        if installed: run([*adb, 'uninstall', package])
        (w / 'check.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
else:
    (w / 'check.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
print(json.dumps({'status': report['status'], 'verified_runs': len(report['rows']), 'apk': str(apk)}, ensure_ascii=False))
