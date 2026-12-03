package dev.mocika.shield.loader;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import java.io.File;
import java.nio.ByteBuffer;
import java.util.List;

public class Ld {
    private static final String RUNTIME_HASH = "dev.mocika.shield.CACHE_RUNTIME_SHA256";
    private static volatile boolean runtimeInitialized;

    static {
        System.loadLibrary("mocikanativeslot");
    }

    /** DEX 注入：通过 JNI 将解密后的 DEX 插入 PathClassLoader，成功返回 true，失败降级到 Java 反射。 */
    static native boolean p(ClassLoader classLoader, String[] dexPaths, String optDirPath);

    static String getSignatureSha256(Context ctx) throws Exception {
        android.content.pm.PackageManager pm = ctx.getPackageManager();
        String pkg = ctx.getPackageName();
        android.content.pm.Signature[] signatures;
        if (android.os.Build.VERSION.SDK_INT >= 28) {
            PackageInfo pi = pm.getPackageInfo(pkg, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES);
            if (pi.signingInfo == null || pi.signingInfo.hasMultipleSigners()) {
                throw new SecurityException("L01");
            }
            signatures = pi.signingInfo.getApkContentsSigners();
        } else {
            @SuppressWarnings("deprecation")
            PackageInfo pi = pm.getPackageInfo(pkg, android.content.pm.PackageManager.GET_SIGNATURES);
            signatures = pi.signatures;
        }
        if (signatures == null || signatures.length != 1 || signatures[0] == null) {
            throw new SecurityException("L02");
        }
        // Signature.toByteArray() 返回 X.509 证书 DER，与 apksigner 的 certificate digest 口径一致。
        byte[] certBytes = signatures[0].toByteArray();
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(certBytes);
        StringBuilder sb = new StringBuilder(64);
        for (byte b : digest) {
            sb.append(String.format("%02X", b & 0xFF));
        }
        return sb.toString();
    }

    /** 从 classes.dex 末尾提取 MSHD 封装的加密 payload，解密解压后返回各 DEX 字节数组。 */
    private static native byte[][] q(Context ctx, byte[] dexData);

    /** 内部原型：由 Native 直接填充 Java 管理的直接缓冲区。 */
    private static native ByteBuffer[] s(Context ctx, byte[] dexData);

    /** Cache hit path: initialize process-local PVM2 without re-inflating cached DEX files. */
    private static native boolean t(Context ctx, byte[] dexData);

    /** 将已认证载荷逐个解压到临时目录，不建立整批 Java DEX 数组。 */
    private static native int aa(Context ctx, byte[] dexData, String directory);

    /** 本地 SO 清单认证，密钥仅保留在 Native 运行时。 */
    static native byte[] ab(String root, byte[] manifest);

    /** Internal PVM2 interpreter entry; the public trampoline bridge remains R8-obfuscatable. */
    static native Object v(int dexIndex, int methodIndex, Object[] args);

    /** Decrypt one authenticated PAS1 record contained in a PAS2 asset stream. */
    static native byte[] u(byte[] encryptedChunk);

    /** Decrypt one RTA1 route-index sidecar; kind is 1 for ARouter and 2 for TheRouter. */
    static native byte[] z(byte[] encryptedBlob, int kind);

    /** Authenticate and install the per-build business-SO key table. */
    static native String[] w(byte[] encryptedKeyTable);

    /** Decrypt the selected business SO's ELF .text section. */
    static native byte[] x(String soName, byte[] encryptedSo);

    /** 每次启动的环境安全检查；位 0 表示反调试，位 1 表示高置信 Root。 */
    static native int r();

    /** 进程级策略：0 阻断、1 兼容、2 严格；阻断后不能重置。 */
    static native void y(int policy);

    static byte[] fetchRemoteIkm(Context ctx, String serverUrl, String tokenId, String certificate) {
        MemoryRuntimeProfiler profiler = MemoryRuntimeProfiler.start();
        if ("https://offline.shellsmith.invalid".equals(serverUrl)) {
            android.os.Bundle reply = ctx.getContentResolver().call(
                    android.net.Uri.parse("content://dev.shellsmith.offlinekeys"), "fetch", tokenId, null);
            byte[] key = reply == null ? null : reply.getByteArray("ikm");
            if (key == null || key.length != 32) throw new SecurityException("K20");
            if (profiler != null) profiler.stage("external_key", 0, 0);
            return key;
        }
        byte[] key = ByosKeyClient.fetch(ctx, serverUrl, tokenId, certificate);
        if (profiler != null) profiler.stage("external_key", 0, 0);
        return key;
    }

    static synchronized void initializeEmbeddedRuntime(Context ctx) throws Exception {
        if (runtimeInitialized) return;
        ApplicationInfo info = ctx.getPackageManager().getApplicationInfo(
                ctx.getPackageName(), PackageManager.GET_META_DATA);
        if (info.metaData == null
                || (!info.metaData.getBoolean("dev.mocika.shield.XOP_PVM2", false)
                && !info.metaData.getBoolean("dev.mocika.shield.BYOS", false)
                && !info.metaData.getBoolean("dev.mocika.shield.OFFLINE_KEYS", false)
                && !info.metaData.containsKey(RUNTIME_HASH))) return;
        MemoryRuntimeProfiler profiler = MemoryRuntimeProfiler.start();
        boolean runtimeDeclared = info.metaData.containsKey(RUNTIME_HASH);
        byte[] dexBytes;
        if (!runtimeDeclared) {
            dexBytes = readClassesDexFromApk(ctx);
        } else {
            String expected = info.metaData.getString(RUNTIME_HASH);
            if (expected == null || !expected.matches("[0-9a-f]{64}")) throw new SecurityException("L09");
            dexBytes = DexCache.readPayload(new File(info.sourceDir),
                    "assets/protector/mocika-runtime.bin", 16 * 1024 * 1024);
            String actual = DexCache.hex(java.security.MessageDigest.getInstance("SHA-256").digest(dexBytes));
            if (!expected.equals(actual)) throw new SecurityException("L09");
        }
        if (profiler != null) profiler.stage(runtimeDeclared ? "cache_runtime_read" : "cache_apk_read", 0, dexBytes.length);
        if (!t(ctx, dexBytes)) throw new RuntimeException("L08");
        runtimeInitialized = true;
        if (profiler != null) profiler.stage("cache_pvm2_init", 0, 0);
    }

    /**
     * 解密并返回各 DEX 字节数组，缓存身份与落盘由 DexCache 统一处理。
     */
    static byte[][] decryptDexBytes(Context ctx) throws Exception {
        return decryptDexBytes(ctx, MemoryRuntimeProfiler.start());
    }

    static byte[][] decryptDexBytes(Context ctx, MemoryRuntimeProfiler profiler) throws Exception {
        byte[] dexBytes = readClassesDexFromApk(ctx);
        if (profiler != null) profiler.stage("apk_read", 0, dexBytes.length);
        byte[][] dexes = q(ctx, dexBytes);
        if (dexes == null || dexes.length == 0)
            throw new RuntimeException("L03");
        runtimeInitialized = true;
        if (profiler != null) profiler.stage("native_decrypt", dexes.length, totalBytes(dexes));
        return dexes;
    }

    static ByteBuffer[] decryptDexBuffers(Context ctx, MemoryRuntimeProfiler profiler)
            throws Exception {
        byte[] dexBytes = readClassesDexFromApk(ctx);
        if (profiler != null) profiler.stage("apk_read", 0, dexBytes.length);
        ByteBuffer[] buffers = s(ctx, dexBytes);
        if (buffers == null || buffers.length == 0) throw new RuntimeException("L07");
        runtimeInitialized = true;
        long total = 0;
        for (ByteBuffer buffer : buffers) total += buffer.remaining();
        if (profiler != null) profiler.stage("native_direct", buffers.length, total);
        return buffers;
    }

    public static List<File> extractDexFiles(Context ctx) throws Exception {
        return DexCache.load(ctx);
    }

    /** 仅供启动编排：DEX 已完整验证，运行时认证必须在原应用启动前汇合。 */
    static List<File> prepareDexFiles(Context ctx) throws Exception {
        return DexCache.load(ctx, false);
    }

    static int extractDexDirectory(Context ctx, File directory) throws Exception {
        int count = aa(ctx, readClassesDexFromApk(ctx), directory.getAbsolutePath());
        if (count > 0) runtimeInitialized = true;
        return count;
    }

    private static byte[] readClassesDexFromApk(Context ctx) throws Exception {
        return DexCache.readPayload(new File(ctx.getApplicationInfo().sourceDir));
    }

    private static long totalBytes(byte[][] dexes) {
        long total = 0;
        for (byte[] dex : dexes) {
            if (dex != null) total += dex.length;
        }
        return total;
    }
}
