#!/usr/bin/env python3
"""编译实际 Native 缓存类，在 24 MiB Java 堆验证 32 MiB 流式摘要及长度拒绝。"""
import argparse,hashlib,os,subprocess,tempfile
from pathlib import Path
r=Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--sdk',type=Path,default=os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT'));a=p.parse_args()
if not a.sdk:p.error('需要 --sdk 或 Android SDK 环境变量')
android=a.sdk/'platforms/android-35/android.jar';src=r/'shield-stub/src/main/java/dev/mocika/shield/loader'
with tempfile.TemporaryDirectory(prefix='native-cache-digest-') as temporary:
 w=Path(temporary);classes=w/'classes';classes.mkdir()
 # JVM 不提供 Android 平台实现；只替换 ABI/路径数据类型，执行实际查找与摘要方法。
 (w/'Build.java').write_text('''package android.os;
 public class Build {public static String[] SUPPORTED_ABIS={"arm64-v8a"},SUPPORTED_64_BIT_ABIS=SUPPORTED_ABIS,SUPPORTED_32_BIT_ABIS={"armeabi-v7a"};public static class VERSION {public static int SDK_INT=22;}}
 ''')
 (w/'ApplicationInfo.java').write_text('''package android.content.pm;
 public class ApplicationInfo {public String sourceDir,nativeLibraryDir,dataDir;public String[] splitSourceDirs,sharedLibraryFiles;public android.os.Bundle metaData;}
 ''')
 (w/'CompileSupport.java').write_text('''package dev.mocika.shield.loader;
class Ld {static boolean p(ClassLoader l,String[] p,String o){throw new AssertionError();}static String[] w(byte[] b){throw new AssertionError();}static byte[] x(String n,byte[] b){throw new AssertionError();}
static byte[] ab(String root,byte[] body){try{javax.crypto.Mac mac=javax.crypto.Mac.getInstance("HmacSHA256");mac.init(new javax.crypto.spec.SecretKeySpec(new byte[32],"HmacSHA256"));mac.update(root.getBytes(java.nio.charset.StandardCharsets.US_ASCII));mac.update((byte)0);return mac.doFinal(body);}catch(Exception error){throw new IllegalStateException(error);}}}
class SharedLibraryCompat {static void prepare(android.content.Context c,java.util.List<java.io.File> f){throw new AssertionError();}}
class DexCache {static boolean isDirectChild(java.io.File p,java.io.File c){throw new AssertionError();}static boolean deleteRecursive(java.io.File p){throw new AssertionError();}}
class MemoryRuntimeProfiler {static MemoryRuntimeProfiler start(){return null;} void stage(String n,int c,long b){}}
''')
 (w/'CacheDigestCheck.java').write_text(r'''package dev.mocika.shield.loader;
import java.io.*;import java.lang.reflect.*;import java.security.*;import java.util.*;
public final class CacheDigestCheck {
 static Method method;
 static String digest(InputStream stream,long size)throws Exception{return (String)method.invoke(null,stream,size);}
 static void reject(InputStream stream,long size,Class<?> type)throws Exception {
  try{digest(stream,size);throw new AssertionError("错误长度被接受");}
  catch(InvocationTargetException error){if(!type.isInstance(error.getCause()))throw error;}
 }
 static String hex(byte[] bytes){StringBuilder b=new StringBuilder();for(byte v:bytes)b.append(String.format("%02x",v&255));return b.toString();}
 public static void main(String[] args)throws Exception {
  method=MocikaNativeLibraries.class.getDeclaredMethod("sha256Hex",InputStream.class,long.class);method.setAccessible(true);
  for(int size:new int[]{0,1,8191,8192,8193,32769,65535,65536,65537}) {
   byte[] bytes=new byte[size];new Random(size).nextBytes(bytes);
   if(!digest(new ByteArrayInputStream(bytes),size).equals(hex(MessageDigest.getInstance("SHA-256").digest(bytes))))throw new AssertionError("摘要不一致");
  }
  reject(new ByteArrayInputStream(new byte[3]),4,EOFException.class);
  reject(new ByteArrayInputStream(new byte[4]),3,SecurityException.class);
  reject(new ByteArrayInputStream(new byte[0]),-1,SecurityException.class);
  reject(new ByteArrayInputStream(new byte[0]),32L*1024*1024+1,SecurityException.class);
  InputStream large=new InputStream(){long left=32L*1024*1024;public int read(){return left-->0?90:-1;}public int read(byte[] b,int off,int len){if(left==0)return -1;int n=(int)Math.min(left,len);Arrays.fill(b,off,off+n,(byte)90);left-=n;return n;}};
  if(!digest(large,32L*1024*1024).equals(args[0]))throw new AssertionError("大库摘要不一致");
  Method abi=MocikaNativeLibraries.class.getDeclaredMethod("findAbi",android.content.pm.ApplicationInfo.class,String[].class);abi.setAccessible(true);
  java.nio.file.Path root=java.nio.file.Files.createTempDirectory("native-abi-");
  try {
   android.content.pm.ApplicationInfo info=new android.content.pm.ApplicationInfo();
   info.sourceDir=root.resolve("base.apk").toString();
   info.splitSourceDirs=new String[]{root.resolve("split.apk").toString()};
   try(java.util.zip.ZipOutputStream zip=new java.util.zip.ZipOutputStream(new FileOutputStream(info.sourceDir))) {}
   String[] names={"missing.so","late.so"};
   for(String value:new String[]{"arm64-v8a","armeabi-v7a","x86","x86_64"}) {
    android.os.Build.SUPPORTED_ABIS=new String[]{value};
    try(java.util.zip.ZipOutputStream zip=new java.util.zip.ZipOutputStream(new FileOutputStream(info.splitSourceDirs[0]))) {zip.putNextEntry(new java.util.zip.ZipEntry("lib/"+value+"/late.so"));zip.closeEntry();}
    if(!value.equals(abi.invoke(null,info,names)))throw new AssertionError("split ABI 查找失败");
    if(abi.invoke(null,info,new String[]{"absent.so"})!=null)throw new AssertionError("接受不存在的库");
   }
   android.os.Build.SUPPORTED_ABIS=new String[]{"x86","x86_64"};
   if(!"x86_64".equals(abi.invoke(null,info,names)))throw new AssertionError("ABI 顺序查找失败");
   info.nativeLibraryDir=root.toString();new File(info.nativeLibraryDir,"late.so").createNewFile();
   if(!"x86".equals(abi.invoke(null,info,names)))throw new AssertionError("解压目录查找失败");
   Method write=MocikaNativeLibraries.class.getDeclaredMethod("writeManifest",File.class,Map.class);write.setAccessible(true);
   Method read=MocikaNativeLibraries.class.getDeclaredMethod("readManifest",File.class);read.setAccessible(true);
   File cache=root.resolve("mn-1-arm64-v8a-table").toFile();if(!cache.mkdir())throw new AssertionError();
   Map<String,String> trusted=new LinkedHashMap<>();trusted.put("libtest.so","a".repeat(64));
   write.invoke(null,cache,trusted);File manifest=new File(cache,"manifest.txt");byte[] authenticated=java.nio.file.Files.readAllBytes(manifest.toPath());
   if(!trusted.equals(read.invoke(null,cache)))throw new AssertionError("合法认证清单未恢复");
   String text=new String(authenticated,java.nio.charset.StandardCharsets.US_ASCII);
   if(!text.startsWith("NSC1 "))throw new AssertionError("清单缺少认证头");
   java.nio.file.Files.writeString(manifest.toPath(),text.replace("a".repeat(64),"b".repeat(64)));
   if(!((Map<?,?>)read.invoke(null,cache)).isEmpty())throw new AssertionError("接受改写摘要的伪造清单");
   java.nio.file.Files.writeString(manifest.toPath(),"a".repeat(64)+" libtest.so\n");
   if(!((Map<?,?>)read.invoke(null,cache)).isEmpty())throw new AssertionError("接受旧版无认证清单");
   File other=root.resolve("mn-1-armeabi-v7a-table").toFile();if(!other.mkdir())throw new AssertionError();
   java.nio.file.Files.write(new File(other,"manifest.txt").toPath(),authenticated);
   if(!((Map<?,?>)read.invoke(null,other)).isEmpty())throw new AssertionError("接受跨 ABI 目录重放");
   write.invoke(null,cache,trusted);if(!trusted.equals(read.invoke(null,cache)))throw new AssertionError("旧清单重建失败");
   Map<String,String> boundary=new LinkedHashMap<>();
   for(int i=0;i<4096;i++)boundary.put("lib"+String.format("%04d",i)+"x".repeat(180)+".so","a".repeat(64));
   write.invoke(null,cache,boundary);
   if(manifest.length()!=1024*1024+70||!boundary.equals(read.invoke(null,cache)))throw new AssertionError("1 MiB 清单正文加认证头边界错误");
   Method batch=MocikaNativeLibraries.class.getDeclaredMethod("cachedDigests",File.class,String[].class,Map.class);batch.setAccessible(true);
   Map<String,String> previous=new LinkedHashMap<>(),expected=new LinkedHashMap<>();
   byte[] chunk=new byte[8192];Arrays.fill(chunk,(byte)19);
   for(int i=0;i<12;i++){
    String name="libcache"+i+".so";File file=root.resolve(name).toFile();
    try(OutputStream out=new FileOutputStream(file)){for(int j=0;j<128;j++)out.write(chunk);}
    previous.put(name,"deliberately-wrong");try(InputStream in=new FileInputStream(file)){expected.put(name,digest(in,file.length()));}
   }
   previous.put("libmissing.so","ignored");previous.put("liboversize.so","ignored");
   try(RandomAccessFile out=new RandomAccessFile(root.resolve("liboversize.so").toFile(),"rw")){out.setLength(32L*1024*1024+1);}
   Object actual=batch.invoke(null,root.toFile(),previous.keySet().toArray(new String[0]),previous);
   if(!expected.equals(actual))throw new AssertionError("批量摘要丢项、使用旧摘要或未排除无效文件");
   if(!((Map<?,?>)batch.invoke(null,root.toFile(),new String[0],previous)).isEmpty())throw new AssertionError("空任务结果错误");
  } finally {try(java.util.stream.Stream<java.nio.file.Path> paths=java.nio.file.Files.walk(root)){for(java.nio.file.Path path:paths.sorted(java.util.Comparator.reverseOrder()).toList())java.nio.file.Files.delete(path);}}
  System.out.println("Native 缓存摘要检查通过：分块边界、截断、超额、上限、32 MiB/24 MiB 堆、认证清单篡改/降级/跨目录拒绝");
 }
}''')
 sources=[src/x for x in ('MocikaNativeLibraries.java','DexInjector.java','ElfMemoryLayout.java','DeferredPayloadClassLoader.java')]
 subprocess.run(['javac','--release','17','-encoding','UTF-8','-cp',str(android),'-d',str(classes),str(w/'Build.java'),str(w/'ApplicationInfo.java'),str(w/'CompileSupport.java'),str(w/'CacheDigestCheck.java'),*map(str,sources)],check=True)
 reference=hashlib.sha256()
 for _ in range(4096):reference.update(b'Z'*8192)
 subprocess.run(['java','-Xmx24m','-cp',str(classes)+os.pathsep+str(android),'dev.mocika.shield.loader.CacheDigestCheck',reference.hexdigest()],check=True,timeout=30)
