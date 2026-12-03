#!/usr/bin/env python3
"""通过宿主 JVM 调用真实 Rust JNI，验证 DEX 移交与全部解密入口的单向门禁。

仅替换 Android Context 类型；宿主 C 占位解释器不参与本检查的密码或语义判定。
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
env = dict(os.environ)
env.update(STUB_BINLOADER_CLASS="dev/mocika/shield/loader/Ld", STUB_METHOD_INJECT_DEX="p",
           STUB_METHOD_EXTRACT_DECRYPT="q", STUB_METHOD_CHECK_ENV="r",
           STUB_METHOD_XOP_INTERPRET="v", STUB_METHOD_DECRYPT_ASSET="u",
           STUB_METHOD_NATIVE_SO_KEYS="w", STUB_METHOD_DECRYPT_SO="x")
built = subprocess.run(["cargo", "build", "-p", "mocikashield", "--message-format=json"], cwd=root,
                       env=env, check=True, stdout=subprocess.PIPE, text=True)
artifacts = [json.loads(line) for line in built.stdout.splitlines()]
library = next(Path(name) for artifact in artifacts if artifact.get("reason") == "compiler-artifact"
               and artifact["target"]["name"] == "mocikashield" for name in artifact["filenames"]
               if Path(name).suffix in (".dll", ".dylib", ".so"))
with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    fixture = work / "dex-handoff.bin"
    subprocess.run(["cargo", "test", "-p", "mocikashield", "jni_handoff_fixture"], cwd=root,
                   env=dict(env, SHELLSMITH_JNI_DEX_FIXTURE=str(fixture)), check=True)
    context = work / "Context.java"
    context.write_text("package android.content; public class Context {}", encoding="utf-8")
    platform = {
        'Log.java': 'package android.util; public class Log { public static int warnings; public static int w(String tag,String message){warnings++;return 0;} }',
        'Build.java': 'package android.os; public class Build { public static class VERSION { public static int SDK_INT=35; } }',
        'TextUtils.java': '''package android.text; public class TextUtils {
            public static String join(CharSequence separator,Object[] values) {
                return java.util.Arrays.stream(values).map(Object::toString).collect(java.util.stream.Collectors.joining(separator));
            }
        }''',
        'BaseDexClassLoader.java': '''package dalvik.system; public class BaseDexClassLoader extends ClassLoader {
            public final DexPathList pathList=new DexPathList(); public static volatile int reports;
            public void reportClassLoaderChain() { reports++;DexPathList.ordered &= pathList.dexElements[0].name.equals("a"); }
        }''',
        'DexPathList.java': '''package dalvik.system; public class DexPathList {
            public static class Element { public final String name;Element(String name){this.name=name;} }
            public Element[] dexElements={new Element("stub")};
            public static volatile int verifications;public static volatile boolean ordered=true,fail;
            public void addDexPath(String paths,java.io.File unused) {
                var next=new java.util.ArrayList<Element>(java.util.List.of(dexElements));
                for(String path:paths.split(java.io.File.pathSeparator))next.add(new Element(path));
                dexElements=next.toArray(new Element[0]);
            }
            public void maybeRunBackgroundVerification(ClassLoader loader) {
                verifications++;ordered &= ((BaseDexClassLoader)loader).pathList==this && dexElements[0].name.equals("a");
                if(fail)throw new IllegalStateException("模拟可选系统优化失败");
            }
        }''',
    }
    for name, content in platform.items():
        (work / name).write_text(content, encoding='utf-8')
    source = work / "Ld.java"
    source.write_text('''package dev.mocika.shield.loader;
import android.content.Context;
import java.lang.reflect.*;
import java.nio.ByteBuffer;
import java.util.*;
public class Ld {
    static native void y(int policy);
    static native boolean p(ClassLoader loader, String[] paths, String optimized);
    static native byte[][] q(Context context, byte[] data);
    static native int r();
    static native ByteBuffer[] s(Context context, byte[] data);
    static native boolean t(Context context, byte[] data);
    static native int aa(Context context, byte[] data, String directory) throws java.io.IOException;
    static native byte[] ab(String root, byte[] manifest);
    static native Object v(int dex, int method, Object[] args);
    static native byte[] u(byte[] data);
    static native String[] w(byte[] data);
    static native byte[] x(String name, byte[] data);
    static native byte[] z(byte[] data, int kind);
    static String getSignatureSha256(Context context) {
        return "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
    }
    static void checkDex(ByteBuffer bytes, int index) {
        int[] sizes={137,65539,1048579};
        if(bytes.remaining()!=sizes[index])throw new AssertionError("DEX 长度");
        for(int p=0;p<sizes[index];p++)
            if((bytes.get(p)&255)!=(p*31+index)%251)throw new AssertionError("DEX 内容："+index+":"+p);
    }
    public static void main(String[] args) throws Exception {
        System.load(args[0]);
        y(1);
        if(args.length==2) {
            for(int i=0;i<2;i++) {
                dalvik.system.DexPathList.fail=i==1;
                if(!p(new dalvik.system.BaseDexClassLoader(),new String[]{"a","b"},""))throw new AssertionError("注入失败");
            }
            if(dalvik.system.DexPathList.verifications!=2 || dalvik.system.BaseDexClassLoader.reports!=2
                    || !dalvik.system.DexPathList.ordered)throw new AssertionError("缓存入口未在正确 DEX 顺序后调用");
            if(android.util.Log.warnings!=1)throw new AssertionError("正常入口错误或可选异常未记录");
            ClassLoader custom=new dalvik.system.BaseDexClassLoader() {
                public void reportClassLoaderChain(){throw new AssertionError("提前调用宿主方法");}
            };
            if(!p(custom,new String[]{"a","b"},""))throw new AssertionError("自定义加载器注入失败");
            if(dalvik.system.DexPathList.verifications!=2)throw new AssertionError("自定义加载器执行额外任务");
            android.os.Build.VERSION.SDK_INT=28;
            if(!p(new dalvik.system.BaseDexClassLoader(),new String[]{"a","b"},""))throw new AssertionError("旧系统注入失败");
            if(dalvik.system.DexPathList.verifications!=2 || dalvik.system.BaseDexClassLoader.reports!=2)throw new AssertionError("旧系统启用了额外校验任务");
            System.out.println("真实 Rust JNI：重排后启动系统校验缓存、可选异常不污染调用、API 28 保持原路径通过");
        }
        byte[] payload=java.nio.file.Files.readAllBytes(java.nio.file.Path.of(args[1]));
        if(args.length>2 && args[2].equals("low-heap")) {
            java.nio.file.Path output=java.nio.file.Files.createTempDirectory("low-heap-dex-");
            if(aa(new Context(),payload,output.toString())!=3)throw new AssertionError("逐个输出数量");
            for(int i=0;i<3;i++) {
                long size=0;byte[] block=new byte[8192];
                try(var input=java.nio.file.Files.newInputStream(output.resolve("c"+(i+1)+".dex"))) {
                    int n;while((n=input.read(block))!=-1) {
                        for(int p=0;p<n;p++)if((block[p]&255)!=((size+p)*31+i)%251)throw new AssertionError("内容不符");
                        size+=n;
                    }
                }
                if(size!=20*1024*1024)throw new AssertionError("长度不符");
                java.nio.file.Files.delete(output.resolve("c"+(i+1)+".dex"));
            }
            ByteBuffer[] direct=s(new Context(),payload);
            System.gc();
            if(direct.length!=3)throw new AssertionError("直接缓冲区数量");
            for(int i=0;i<direct.length;i++) {
                if(!direct[i].isDirect()||direct[i].remaining()!=20*1024*1024)throw new AssertionError("直接缓冲区长度");
                for(int offset=0;offset<direct[i].remaining();offset++)
                    if((direct[i].get(offset)&255)!=(offset*31+i)%251)throw new AssertionError("GC 后直接缓冲内容不符");
            }
            try { q(new Context(),payload);throw new AssertionError("对照未触发堆上限"); }
            catch(OutOfMemoryError expected) {}
            System.out.println("32 MiB Java 堆：旧整批数组 OOM，逐个写盘完整恢复 3×20 MiB DEX");
            System.out.println("32 MiB Java 堆：逐个移交直接缓冲区恢复 3×20 MiB DEX，GC 后内容完整");
            return;
        }
        byte[][] arrays=q(new Context(),payload);
        ByteBuffer[] buffers=s(new Context(),payload);
        if(arrays.length!=3||buffers.length!=3)throw new AssertionError("DEX 数量");
        for(int i=0;i<3;i++) {
            checkDex(ByteBuffer.wrap(arrays[i]),i);checkDex(buffers[i],i);
            if(!buffers[i].isDirect())throw new AssertionError("未返回直接缓冲区");
        }
        arrays[0][0]^=1;checkDex(buffers[0],0);
        java.nio.file.Path output=java.nio.file.Files.createTempDirectory("streamed-dex-");
        if(aa(new Context(),payload,output.toString())!=3)throw new AssertionError("逐个输出 DEX 数量");
        for(int i=0;i<3;i++)
            checkDex(ByteBuffer.wrap(java.nio.file.Files.readAllBytes(output.resolve("c"+(i+1)+".dex"))),i);
        byte[] tampered=payload.clone();tampered[tampered.length-1]^=1;
        java.nio.file.Path badOutput=java.nio.file.Files.createTempDirectory("rejected-dex-");
        try { aa(new Context(),tampered,badOutput.toString());throw new AssertionError("接受了篡改载荷"); }
        catch(java.io.IOException expected) {}
        try(var files=java.nio.file.Files.list(badOutput)) {
            if(files.findAny().isPresent())throw new AssertionError("认证失败却交付了文件");
        }
        System.out.println("真实 Rust JNI：两种输出的三个不同大小 DEX 移交及独立所有权通过");
        Object[][] cases = {
            {"q",new Class<?>[]{Context.class,byte[].class},new Object[]{new Context(),new byte[0]}},
            {"s",new Class<?>[]{Context.class,byte[].class},new Object[]{new Context(),new byte[0]}},
            {"t",new Class<?>[]{Context.class,byte[].class},new Object[]{new Context(),new byte[0]}},
            {"aa",new Class<?>[]{Context.class,byte[].class,String.class},new Object[]{new Context(),new byte[0],output.toString()}},
            {"v",new Class<?>[]{int.class,int.class,Object[].class},new Object[]{0,0,new Object[0]}},
            {"u",new Class<?>[]{byte[].class},new Object[]{new byte[0]}},
            {"w",new Class<?>[]{byte[].class},new Object[]{new byte[0]}},
            {"x",new Class<?>[]{String.class,byte[].class},new Object[]{"libtest.so",new byte[0]}},
            {"z",new Class<?>[]{byte[].class,int.class},new Object[]{new byte[0],1}},
            {"ab",new Class<?>[]{String.class,byte[].class},new Object[]{"",new byte[0]}}
        };
        // 有效策略下应进入原解析/输入校验，不能因为新增门禁无条件拒绝所有调用。
        for (Object[] row : cases) {
            Method method = Ld.class.getDeclaredMethod((String)row[0],(Class<?>[])row[1]);
            try { method.invoke(null,(Object[])row[2]); }
            catch (InvocationTargetException error) {
                if (error.getCause() instanceof SecurityException
                        && error.getCause().getMessage().startsWith("S01")) throw new AssertionError((String)row[0],error);
            }
        }
        y(0);
        for (Object[] row : cases) {
            Method method = Ld.class.getDeclaredMethod((String)row[0],(Class<?>[])row[1]);
            try { method.invoke(null,(Object[])row[2]); throw new AssertionError(row[0]); }
            catch (InvocationTargetException error) {
                if (!(error.getCause() instanceof SecurityException)
                        || !error.getCause().getMessage().startsWith("S01")) throw new AssertionError((String)row[0],error);
            }
        }
        try { y(1); throw new AssertionError("阻断后重新放行"); }
        catch (SecurityException expected) {}
        System.out.println("真实 Rust JNI：DEX 输出及缓存、PVM2、PAS2、SO 密钥表/解密、缓存认证和路由资源共 10 个入口阻断通过");
    }
}''', encoding="utf-8")
    subprocess.run(["javac", "--release", "17", "-d", str(work), str(context), str(source),
                    *[str(work / name) for name in platform]], check=True)
    subprocess.run(["java", "-ea", "-cp", str(work), "dev.mocika.shield.loader.Ld", str(library), str(fixture)], check=True)
    large = work / 'large-dex-handoff.bin'
    subprocess.run(["cargo", "test", "-p", "mocikashield", "jni_handoff_fixture"], cwd=root,
                   env=dict(env, SHELLSMITH_JNI_DEX_FIXTURE=str(large), SHELLSMITH_JNI_LARGE_DEX='1'), check=True)
    subprocess.run(["java", "-Xmx32m", "-XX:MaxDirectMemorySize=128m", "-ea", "-cp", str(work), "dev.mocika.shield.loader.Ld",
                    str(library), str(large), "low-heap"], check=True)
