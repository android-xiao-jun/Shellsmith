#!/usr/bin/env python3
"""编译真实加载器与 NDK 桥进行设备检查；文件加载占位仅用于验证该路径未被执行。"""
import argparse,os,platform,subprocess,sys,tempfile,time,uuid,zipfile
from pathlib import Path
r=Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser(description="在指定 Android 设备验证真实 DEX 元素移交、SO 内存桥、依赖和并发 JNI；只安装独立临时测试包")
p.add_argument('--sdk',required=True,type=Path);p.add_argument('--ndk',required=True,type=Path);p.add_argument('--serial',required=True)
p.add_argument('--file-mode',action='store_true',help='验证相同归档引用在文件 SO 模式下的行为')
args=p.parse_args();sdk=args.sdk;bt=sdk/'build-tools/35.0.0'
abi=subprocess.check_output(['adb','-s',args.serial,'shell','getprop','ro.product.cpu.abi'],text=True).strip()
target={'arm64-v8a':'aarch64-linux-android31','armeabi-v7a':'armv7a-linux-androideabi31','x86':'i686-linux-android31','x86_64':'x86_64-linux-android31'}[abi]
host={'Darwin':'darwin-x86_64','Linux':'linux-x86_64','Windows':'windows-x86_64'}[platform.system()]
cc=args.ndk/'toolchains/llvm/prebuilt'/host/'bin'/('clang.exe' if platform.system()=='Windows' else 'clang')
with tempfile.TemporaryDirectory(prefix='shellsmith-native-memory-') as directory:
    w=Path(directory)
    env=dict(os.environ,PROBE_PASSWORD='shellsmith-memory-probe')
    def run(cmd):
     p=subprocess.run(list(map(str,cmd)),capture_output=True,text=True,env=env,timeout=180)
     if p.returncode:raise RuntimeError(str(cmd[0])+' 失败\n'+p.stdout+p.stderr)
     return p.stdout
    run([cc,'--target='+target,'-shared','-fPIC','-Wl,-z,max-page-size=16384',r/'shield-stub/src/native-memory/native_bootstrap.c','-ldl','-o',w/'libfdzip.so'])
    (w/'dependency.c').write_text('int dependency(void){return 40;}',encoding="utf-8")
    (w/'probe.c').write_text(r"""#include <jni.h>
    extern int dependency(void);
    static int constructors,loads;
    __attribute__((constructor)) static void initialize(void){constructors++;}
    static jint registered(JNIEnv* env,jclass cls){return dependency()+3;}
    JNIEXPORT jint JNICALL Java_dev_shellsmith_memprobe_Payload_answer(JNIEnv* e,jclass c){return dependency()+2;}
    JNIEXPORT jint JNICALL Java_dev_shellsmith_memprobe_Payload_state(JNIEnv* e,jclass c){return constructors*100+loads*10;}
    JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm,void* reserved){JNIEnv* env;loads++;if((*vm)->GetEnv(vm,(void**)&env,JNI_VERSION_1_6)!=JNI_OK)return JNI_ERR;jclass cls=(*env)->FindClass(env,"dev/shellsmith/memprobe/Payload");if(!cls)return JNI_ERR;JNINativeMethod method={"registeredAnswer","()I",(void*)registered};if((*env)->RegisterNatives(env,cls,&method,1)!=JNI_OK)return JNI_ERR;return JNI_VERSION_1_6;}
    """,encoding="utf-8")
    run([cc,'--target='+target,'-shared','-fPIC','-Wl,-soname,libdependency.so',w/'dependency.c','-o',w/'libdependency.so'])
    run([cc,'--target='+target,'-shared','-fPIC','-Wl,--pack-dyn-relocs=none',w/'probe.c','-L'+str(w),'-ldependency','-o',w/'libprobe.so'])
    run([sys.executable,r/'tests/scripts/check-native-memory-elf.py',w/'libprobe.so',w/'normalized.so','libprobe.so'])
    (w/'libprobe.so').write_bytes((w/'normalized.so').read_bytes())
    (w/'Payload.java').write_text(r"""package dev.shellsmith.memprobe;
    public class Payload{
     static java.util.Map<String,Integer> descriptors(String root)throws Exception{
      String canonical=new java.io.File(root).getCanonicalPath()+"/";
      java.util.Map<String,Integer> result=new java.util.TreeMap<>();
      for(String fd:new java.io.File("/proc/self/fd").list())try{
       String path=android.system.Os.readlink("/proc/self/fd/"+fd);
       if(path.startsWith(root+"/")||path.startsWith(canonical)||path.contains("memfd:ss-native-"))result.put(path,result.getOrDefault(path,0)+1);
      }catch(android.system.ErrnoException closed){}
      return result;
     }
     static native int answer();static native int registeredAnswer();static native int state();static native int diskAnswer();
     public static String load(String root,byte[] dep,byte[] probe,byte[] disk)throws Exception{
      java.util.Map<String,Integer> beforeInvalid=descriptors(root);
      for(int i=0;i<32;i++){
       try{dev.mocika.shield.memory.NativeBootstrap.load("libinvalid.so",new byte[16385]);throw new AssertionError("接受无效ELF");}
       catch(SecurityException expected){}
      }
      if(!descriptors(root).equals(beforeInvalid))throw new AssertionError("失败加载泄漏探针文件或 memfd: "+beforeInvalid+" -> "+descriptors(root));
      java.io.File reference=new java.io.File(root,"libprobe.so");
      byte[] marker=new byte[40];java.nio.ByteBuffer.wrap(marker).putInt(0x4d534e52).putInt(1).put(java.security.MessageDigest.getInstance("SHA-256").digest("libprobe.so".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
      try(java.io.FileOutputStream out=new java.io.FileOutputStream(reference)){out.write(marker);}
      System.load(reference.getAbsolutePath());
      java.io.File legacy=new java.io.File(root,"legacy/libprobe.so");legacy.getParentFile().mkdirs();
      try(java.io.FileOutputStream out=new java.io.FileOutputStream(legacy)){out.write(probe);}
      try{System.load(legacy.getAbsolutePath());throw new AssertionError("受保护同名明文未被拒绝");}
      catch(SecurityException expected){}
      android.util.Log.i("PlatformProbe","PROTECTED_NAME_PLAINTEXT_REJECTED");
      byte[] bad=marker.clone();bad[39]^=1;
      java.util.Map<String,Integer> beforeBad=descriptors(root);
      for(int i=0;i<32;i++){
       try(java.io.FileOutputStream out=new java.io.FileOutputStream(reference)){out.write(bad);}
       try{System.load(reference.getAbsolutePath());throw new AssertionError("接受损坏引用");}catch(SecurityException expected){}
      }
      if(!descriptors(root).equals(beforeBad))throw new AssertionError("损坏引用泄漏探针文件或 memfd: "+beforeBad+" -> "+descriptors(root));
      try(java.io.FileOutputStream out=new java.io.FileOutputStream(reference)){out.write(marker);}
      java.io.File fallback=new java.io.File(root,"libfallback.so");fallback.setWritable(true,true);
      try(java.io.FileOutputStream out=new java.io.FileOutputStream(fallback)){out.write(disk);}fallback.setReadOnly();
      System.load(fallback.getAbsolutePath());if(diskAnswer()!=102)throw new AssertionError("普通绝对路径 JNI 归属错误");
      android.util.Log.i("PlatformProbe","ARCHIVE_ROUTE_AND_DISK_FALLBACK_OK");
      java.util.concurrent.atomic.AtomicReference<Throwable> error=new java.util.concurrent.atomic.AtomicReference<>();
      Thread[] threads=new Thread[4];for(int i=0;i<threads.length;i++){threads[i]=new Thread(()->{try{for(int j=0;j<5;j++)System.loadLibrary("probe");}catch(Throwable e){error.set(e);}});threads[i].start();}
      for(Thread t:threads)t.join();if(error.get()!=null)throw new RuntimeException(error.get());return answer()+":"+registeredAnswer()+":"+state();
     }
    }
    """,encoding="utf-8")
    (w/'PlatformProbe.java').write_text(r"""package dev.mocika.shield.loader;
    import android.app.Activity;import android.os.*;import java.nio.*;import java.io.*;import dalvik.system.InMemoryDexClassLoader;
    public class PlatformProbe extends Activity{
     public void onCreate(Bundle b){super.onCreate(b);try{
      String root=getFilesDir().getAbsolutePath();
      Ld.probe=read("libprobe.so");Ld.dependency=read("libdependency.so");
      Class<?> memory=Class.forName("dev.mocika.shield.loader.MocikaNativeLibraries$MemoryLoader");
      java.lang.reflect.Constructor<?> constructor=memory.getDeclaredConstructor(android.content.Context.class,ClassLoader.class,String.class,String[].class);constructor.setAccessible(true);
      ClassLoader loader=(ClassLoader)constructor.newInstance(this,getClassLoader(),Build.SUPPORTED_ABIS[0],new String[]{"libprobe.so","libdependency.so"});
      byte[] image=read("payload.dex");ByteBuffer input=ByteBuffer.allocateDirect(image.length);input.put(image);input.flip();ByteBuffer[] buffers={input};
      try{DexInjector.injectMemory(loader,new ByteBuffer[0]);throw new AssertionError("接受空载荷");}catch(SecurityException expected){}
      DexInjector.injectMemory(loader,buffers);
      java.lang.reflect.Field ready=memory.getDeclaredField("ready");ready.setAccessible(true);ready.setBoolean(loader,true);
      java.lang.reflect.Field inventory=memory.getDeclaredField("parentClasses");inventory.setAccessible(true);if(inventory.get(loader)==null)throw new AssertionError("父路径优化未启用");
      try{DexInjector.injectMemory(loader,buffers);throw new AssertionError("重复注入");}catch(SecurityException expected){}
      if(loader.loadClass("android.os.Build")!=Build.class)throw new AssertionError("系统类被覆盖");
      Class<?> parentChoice=loader.loadClass("dev.shellsmith.memprobe.ParentChosen");
      if(parentChoice.getClassLoader()!=getClassLoader()||!"parent".equals(parentChoice.getMethod("value").invoke(null)))throw new AssertionError("父类优先级变化");
      Object generated=java.lang.reflect.Proxy.newProxyInstance(getClassLoader(),new Class<?>[]{Runnable.class},(object,method,arguments)->null);
      if(loader.loadClass(generated.getClass().getName())!=generated.getClass())throw new AssertionError("父路径生成类的身份变化");
      if(loader.loadClass("dev.shellsmith.memprobe.Payload").getClassLoader()!=loader)throw new AssertionError("业务加载器错误");
      if(loader.loadClass("dev.mocika.shield.memory.NativeBootstrap").getClassLoader()!=loader)throw new AssertionError("辅助加载器错误");
      Object value=loader.loadClass("dev.shellsmith.memprobe.Payload").getMethod("load",String.class,byte[].class,byte[].class,byte[].class).invoke(null,root,read("libdependency.so"),read("libprobe.so"),read("libfallback.so"));
      java.lang.reflect.Field path=null;for(Class<?> type=getClassLoader().getClass();type!=null;type=type.getSuperclass()){try{path=type.getDeclaredField("pathList");break;}catch(NoSuchFieldException missing){}}
      path.setAccessible(true);Object parentPath=path.get(getClassLoader());java.lang.reflect.Field elements=parentPath.getClass().getDeclaredField("dexElements");elements.setAccessible(true);Object[] before=(Object[])elements.get(parentPath);
      ClassLoader late=new InMemoryDexClassLoader(ByteBuffer.wrap(read("late.dex")),getClassLoader().getParent());Object latePath=path.get(late);Object[] additions=(Object[])elements.get(latePath);
      Object[] updated=(Object[])java.lang.reflect.Array.newInstance(before.getClass().getComponentType(),before.length+additions.length);System.arraycopy(before,0,updated,0,before.length);System.arraycopy(additions,0,updated,before.length,additions.length);
      elements.set(parentPath,updated);
      try{Class<?> choice=loader.loadClass("dev.shellsmith.memprobe.LateChosen");if(choice.getClassLoader()!=getClassLoader()||!"parent-late".equals(choice.getMethod("value").invoke(null)))throw new AssertionError("父路径更新后未恢复优先级");}finally{elements.set(parentPath,before);}
      android.util.Log.i("PlatformProbe","CLASS_PRIORITY_AND_UPDATE_OK");
      android.util.Log.i("PlatformProbe","JNI_RESULT="+value);
     }catch(Throwable t){android.util.Log.e("PlatformProbe","JNI_FAILED",t);}}
     byte[] read(String name)throws Exception{try(InputStream in=getAssets().open(name);ByteArrayOutputStream out=new ByteArrayOutputStream()){byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1)out.write(b,0,n);return out.toByteArray();}}
    }
    """,encoding="utf-8")
    (w/'fallback.c').write_text('#include <jni.h>\nJNIEXPORT jint JNICALL Java_dev_shellsmith_memprobe_Payload_diskAnswer(JNIEnv* e,jclass c){return 102;}',encoding='utf-8')
    run([cc,'--target='+target,'-shared','-fPIC','-Wl,-soname,libfallback.so',w/'fallback.c','-o',w/'libfallback.so'])
    if args.file_mode:
     source=w/'PlatformProbe.java';java=source.read_text();a=java.index('      Class<?> memory=');b=java.index('      if(loader.loadClass("android.os.Build")',a)
     java=java[:a]+'''      MocikaNativeLibraries.install(this,getClassLoader());
      byte[] image=read("payload.dex");ByteBuffer input=ByteBuffer.allocateDirect(image.length);input.put(image);input.flip();
      ClassLoader loader=new InMemoryDexClassLoader(new ByteBuffer[]{input},MocikaNativeLibraries.searchPath(this),getClassLoader());
'''+java[b:];source.write_text(java,encoding='utf-8')
    (w/'assets').mkdir(exist_ok=True);(w/'assets/libfallback.so').write_bytes((w/'libfallback.so').read_bytes());(w/'assets/libdependency.so').write_bytes((w/'libdependency.so').read_bytes());(w/'assets/libprobe.so').write_bytes((w/'libprobe.so').read_bytes())
    (w/'assets/protector').mkdir();(w/'assets/protector/mocika-sokeys.bin').write_bytes(b'fixture')
    (w/'disk-probe.c').write_text((w/'probe.c').read_text().replace('dependency()+2','dependency()+62'),encoding="utf-8")
    run([cc,'--target='+target,'-shared','-fPIC','-Wl,-soname,libprobe.so',w/'disk-probe.c','-L'+str(w),'-ldependency','-o',w/'libdiskprobe.so'])
    for n in ['payload-classes','app-classes','payload-dex','app-dex','assets','parent-src','payload-src','late-src','late-classes','late-dex']: (w/n).mkdir(exist_ok=True)
    for folder,value in [('parent-src','parent'),('payload-src','payload')]:
     (w/folder/'ParentChosen.java').write_text('package dev.shellsmith.memprobe;public class ParentChosen{public static String value(){return "'+value+'";}}',encoding='utf-8')
    for folder,value in [('late-src','parent-late'),('payload-src','payload-late')]:
     (w/folder/'LateChosen.java').write_text('package dev.shellsmith.memprobe;public class LateChosen{public static String value(){return "'+value+'";}}',encoding='utf-8')
    (w/'payload-src/Build.java').write_text('package android.os;public class Build{}',encoding='utf-8')
    run(['javac','--release','17','-d',w/'late-classes',w/'late-src/LateChosen.java'])
    run(['java','-cp',bt/'lib/d8.jar','com.android.tools.r8.D8','--min-api','31','--output',w/'late-dex',*sorted((w/'late-classes').rglob('*.class'))])
    (w/'assets/late.dex').write_bytes((w/'late-dex/classes.dex').read_bytes())
    run(['javac','-encoding','UTF-8','--release','17','-cp',sdk/'platforms/android-35/android.jar','-d',w/'payload-classes',w/'Payload.java',*sorted((w/'payload-src').glob('*.java')),r/'shield-stub/src/native-memory/java/dev/mocika/shield/memory/NativeBootstrap.java'])
    run(['java','-cp',bt/'lib/d8.jar','com.android.tools.r8.D8','--min-api','31','--lib',sdk/'platforms/android-35/android.jar','--output',w/'payload-dex',*sorted((w/'payload-classes').rglob('*.class'))])
    (w/'call-check').mkdir()
    run(['javac','-encoding','UTF-8','-cp',r/'tools/xop-pvm2-packer.jar','-d',w/'call-check',r/'tests/java/com/yqsh/protector/packer/NativeArchiveCallCheck.java'])
    check=['java','-cp',str(r/'tools/xop-pvm2-packer.jar')+os.pathsep+str(w/'call-check'),'com.yqsh.protector.packer.NativeArchiveCallCheck']
    run(check);run(check+[w/'payload-dex/classes.dex'])
    (w/'assets/payload.dex').write_bytes((w/'payload-dex/classes.dex').read_bytes())
    # 仅占位不属于本检查的密码、磁盘缓存入口；类解析、ELF 检查与 JNI 桥使用实际源码。
    (w/'CompileSupport.java').write_text('''package dev.mocika.shield.loader;
class Ld {static byte[] probe,dependency;static boolean p(ClassLoader l,String[] p,String o){throw new AssertionError("不应进入文件加载");}static String[] w(byte[] b){return new String[]{"libprobe.so","libdependency.so"};}static byte[] x(String name,byte[] input){return (name.equals("libprobe.so")?probe:dependency).clone();}static byte[] ab(String root,byte[] body){try{javax.crypto.Mac mac=javax.crypto.Mac.getInstance("HmacSHA256");mac.init(new javax.crypto.spec.SecretKeySpec(new byte[32],"HmacSHA256"));mac.update(root.getBytes(java.nio.charset.StandardCharsets.US_ASCII));mac.update((byte)0);return mac.doFinal(body);}catch(Exception error){throw new IllegalStateException(error);}}}
class SharedLibraryCompat {static void prepare(android.content.Context c,java.util.List<java.io.File> f){throw new AssertionError("不应进入文件加载");}}
class DexCache {static boolean isDirectChild(java.io.File p,java.io.File c){throw new AssertionError("本检查不读取缓存");}static boolean deleteRecursive(java.io.File p){throw new AssertionError("本检查不删除缓存");}}
class MemoryRuntimeProfiler {static MemoryRuntimeProfiler start(){return null;} void stage(String n,int c,long b){}}
''',encoding='utf-8')
    run(['javac','-encoding','UTF-8','--release','17','-cp',sdk/'platforms/android-35/android.jar','-d',w/'app-classes',w/'PlatformProbe.java',w/'CompileSupport.java',w/'parent-src/ParentChosen.java',*[r/'shield-stub/src/main/java/dev/mocika/shield/loader'/name for name in ['DexInjector.java','MocikaNativeLibraries.java','ElfMemoryLayout.java','DeferredPayloadClassLoader.java']]])
    run(['java','-cp',bt/'lib/d8.jar','com.android.tools.r8.D8','--min-api','31','--lib',sdk/'platforms/android-35/android.jar','--output',w/'app-dex',*sorted((w/'app-classes').rglob('*.class'))])
    (w/'AndroidManifest.xml').write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.shellsmith.nativememory.loader.shieldtest"><uses-sdk android:minSdkVersion="31" android:targetSdkVersion="35"/><application android:debuggable="true" android:allowBackup="false" android:extractNativeLibs="true"><activity android:name="dev.mocika.shield.loader.PlatformProbe" android:exported="true"/></application></manifest>',encoding="utf-8")
    run([bt/'aapt2','link','--manifest',w/'AndroidManifest.xml','-I',sdk/'platforms/android-35/android.jar','-A',w/'assets','-o',w/'base.apk'])
    with zipfile.ZipFile(w/'base.apk') as z,zipfile.ZipFile(w/'platform-unsigned.apk','w') as out:
     for e in z.infolist():out.writestr(e,z.read(e))
     out.write(w/'app-dex/classes.dex','classes.dex')
     out.write(w/'libfdzip.so',f'lib/{abi}/libmocikafdbootstrap.so')
     out.write(w/'libdiskprobe.so',f'lib/{abi}/libprobe.so')
     out.write(w/'libdependency.so',f'lib/{abi}/libdependency.so')
    key=w/'platform.p12'
    if not key.exists():run(['keytool','-genkeypair','-noprompt','-keystore',key,'-storetype','PKCS12','-storepass:env','PROBE_PASSWORD','-alias','test','-keyalg','RSA','-validity','90','-dname','CN=Shellsmith Memory Platform Probe'])
    key.chmod(0o600)
    run(['java','-jar',r/'tools/apksigner.jar','sign','--ks',key,'--ks-pass','env:PROBE_PASSWORD','--ks-key-alias','test','--out',w/'platform.apk',w/'platform-unsigned.apk'])
    serial=args.serial;package='dev.shellsmith.nativememory.loader.shieldtest';a=['adb','-s',serial]
    assert 'package:'+package not in run(a+['shell','pm','list','packages',package])
    installed=False
    try:
     run(a+['install',w/'platform.apk']);installed=True
     marker=uuid.uuid4().hex;run(a+['shell','log','-t','ShellsmithLoaderProbe',marker])
     run(a+['shell','am','start','-W','-n',package+'/dev.mocika.shield.loader.PlatformProbe'])
     for attempt in range(40):
      logs=run(a+['logcat','-d','-s','ShellsmithLoaderProbe:I','PlatformProbe:I','*:S']);assert marker in logs;logs=logs.split(marker,1)[1]
      if 'JNI_RESULT=' in logs or 'JNI_FAILED' in logs:break
      time.sleep(.25)
     (w/'platform-result.log').write_text(logs,encoding="utf-8");print(logs)
     assert 'JNI_RESULT=42:43:110' in logs and 'CLASS_PRIORITY_AND_UPDATE_OK' in logs and 'ARCHIVE_ROUTE_AND_DISK_FALLBACK_OK' in logs and 'PROTECTED_NAME_PLAINTEXT_REJECTED' in logs
    finally:
     if installed:run(a+['uninstall',package])
