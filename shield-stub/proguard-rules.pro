# Shellsmith 运行时库 ProGuard 规则
#
# 整体策略：allowobfuscation 允许 R8 自由混淆类名和成员名。
# 构建脚本（build-stub.sh）会在 R8 产出 mapping.txt 后，重新编译 Rust，
# 将混淆后的类名/方法名通过环境变量注入编译期常量，保持 DEX 与 .so 一致。

# BinLoader 已重命名为 Ld（源码层面已无意义），R8 内置规则仍会保留类名，
# 但保留的是已匿名的 Ld，避免 BinLoader 字符串出现在产物中。
# native 方法通过 RegisterNatives 绑定，R8 无法静态追踪，必须显式声明防止被裁剪。
# getSignatureSha256 由 Rust 侧通过混淆后的方法名反射调用，同样需防裁剪。
-keep,allowobfuscation class dev.mocika.shield.loader.Ld { *; }

# Xop transform-only trampolines obtain both owner and method from metadata. This is
# intentionally a plain Java bridge: the JNI entry lives in Ld, so R8 can rename both
# identifiers without Android's native-member keep rule pinning the owner.
-keep,allowobfuscation class dev.mocika.shield.loader.XopVmBridge {
    public static java.lang.Object interpret(int, int, java.lang.Object[]);
}

# Asset callsites are rewritten before the Stub is injected. The class remains build-obfuscated,
# while the two overloads intentionally retain one shared method name for the transform contract.
-keep,allowobfuscation class dev.mocika.shield.loader.MocikaAssets { *; }
-keepclassmembernames class dev.mocika.shield.loader.MocikaAssets {
    public static java.io.InputStream open(android.content.res.AssetManager, java.lang.String);
    public static java.io.InputStream open(android.content.res.AssetManager, java.lang.String, int);
    public static android.content.res.AssetFileDescriptor openFd(android.content.res.AssetManager, java.lang.String);
    public static android.content.res.AssetManager assets(android.content.Context);
    public static android.content.res.AssetManager assets(android.content.res.Resources);
}

# Stable compileOnly API for fast-follow/on-demand Asset Packs and deferred
# dynamic-feature refresh. Business code may call this class before protection,
# so its package and public method names are a compatibility contract.
-keep public class dev.mocika.shield.loader.MocikaPlayDelivery { public *; }
-keep public class dev.mocika.shield.loader.MocikaProtectedResources { public *; }
-keep public class dev.mocika.shield.loader.MocikaInstallationProof { public *; }
-keep public class dev.mocika.shield.loader.MocikaNativeLibraries {
    public static java.lang.String archiveLibrary(java.lang.ClassLoader, java.lang.String);
    public static java.lang.String libraryPath(java.lang.ClassLoader, java.lang.String);
}

# StubApp：类名允许混淆（shield-cli 从 metadata.json 读取混淆后的类名）。
# 框架入口方法（attachBaseContext/onCreate/getApplicationContext）覆盖 Application 父类，
# R8 在有 android.jar 约束时不会重命名覆盖方法；显式声明仅为防止被裁剪。
# 其余方法（injectDexElements、makeRealApp 等）由 R8 从三个入口追踪保留，名称可混淆。
-keep,allowobfuscation class dev.mocika.shield.loader.StubApp {
    <init>();
    protected void attachBaseContext(android.content.Context);
    public void onCreate();
    public android.content.Context getApplicationContext();
}

# AppComponentFactory 由系统按 Manifest 类名创建，类名写入对应的资源元数据。
# 所有框架回调必须整体保留，避免 R8 无法感知的系统调用被裁剪。
-keep,allowobfuscation class dev.mocika.shield.loader.StubComponentFactory { *; }
-keep,allowobfuscation class dev.mocika.shield.loader.StandardComponentFactory { *; }

# 桥内包含旧系统不存在的 AppComponentFactory 引用，禁止 R8 内联回 StubApp。
-keep,allowobfuscation class dev.mocika.shield.loader.MemoryRuntimeBridge { *; }

# ARouterCompat：由 StubApp.onCreate 调用链追踪保留，无需显式 keep。
# 类名和方法名均可被 R8 混淆。

# 将壳类打包到固定前缀 msk，与 app 自身混淆产物（通常 a/b/c）隔离，避免类名冲突
-repackageclasses 'msk'

# 不混淆异常类名（便于 crash 日志分析）
-keepnames class * extends java.lang.Exception

# 保留行号（便于 crash 定位），不保留 SourceFile（隐藏 .java 文件名）
-keepattributes LineNumberTable

# DEX 调用改写的固定桥，框架回调保留以兼容旧 Android 接口。
-keep class dev.mocika.shield.loader.MocikaUi { public *; }

-keepclassmembernames class dev.mocika.shield.loader.Ld {
    # JNI_OnLoad 按固定名称注册；独立 R8（BYOS）没有 AGP 的默认 native 保留规则。
    static native java.nio.ByteBuffer[] s(android.content.Context, byte[]);
    static native boolean t(android.content.Context, byte[]);
    static native int aa(android.content.Context, byte[], java.lang.String);
    static native byte[] ab(java.lang.String, byte[]);
    static native void y(int);
    static native byte[] z(byte[], int);
}

# BYOS 回调由 JNI 按稳定方法名调用；类名沿用现有构建映射。
-keepclassmembers class dev.mocika.shield.loader.Ld {
    static byte[] fetchRemoteIkm(android.content.Context, java.lang.String, java.lang.String, java.lang.String);
}

# 描述符读取仅在 API 21+ 执行，禁止内联到旧系统加载路径。
-keep,allowobfuscation class dev.mocika.shield.loader.MocikaNativeLibraries$ArchiveReference { *; }
