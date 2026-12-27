package dev.mocika.shield.loader;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.util.Log;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.DataInputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

final class DexCache {
    private static final String TAG = "cx";
    private static final String DONE = ".done";
    private static final String KEY_SCHEMA = "dev.mocika.shield.CACHE_SCHEMA";
    private static final String KEY_COUNT = "dev.mocika.shield.CACHE_DEX_COUNT";
    private static final String KEY_ROOT = "dev.mocika.shield.CACHE_ROOT_SHA256";
    private static final int SCHEMA = 1;
    private static final int BUFFER_SIZE = 64 * 1024;

    private DexCache() {}

    /** 三种加载路径共用：按 ZIP 声明长度读满，避免整块缓冲的二次复制。 */
    static byte[] readPayload(File apk) throws Exception {
        return readPayload(apk, "classes.dex", 256 * 1024 * 1024);
    }

    static byte[] readPayload(File apk, String entryName, int maximum) throws Exception {
        try (java.util.zip.ZipFile zip = new java.util.zip.ZipFile(apk)) {
            java.util.zip.ZipEntry entry = zip.getEntry(entryName);
            if (entry == null) throw new SecurityException("L04");
            long size = entry.getSize();
            if (size <= 0 || size > maximum) throw new SecurityException("L05");
            byte[] bytes = new byte[(int) size];
            try (DataInputStream input = new DataInputStream(zip.getInputStream(entry))) {
                input.readFully(bytes);
                if (input.read() != -1) throw new SecurityException("L06");
            }
            return bytes;
        }
    }

    // 同一进程的重叠文件锁会抛异常。跨进程必须从判断 .tmp 残留一直互斥到
    // ART 打开全部 DEX，避免把加载期间短暂出现的 .flock 文件当成非法缓存。
    static synchronized List<File> load(Context context, ClassLoader loader, Thread nativeWorker,
                                        MemoryRuntimeProfiler startupProfiler) throws Exception {
        try (FileOutputStream file = openLock(context)) {
            file.getChannel().lock();
            List<File> dexFiles = loadLocked(context, nativeWorker == null);
            if (startupProfiler != null) startupProfiler.stage("file_dex", dexFiles.size(), 0);
            // 常规启动仍并行准备原生库，调用方在锁外等待该任务完成。
            if (nativeWorker != null) nativeWorker.start();
            if (loader != null) DexInjector.inject(context, loader, dexFiles);
            return dexFiles;
        }
    }

    private static List<File> loadLocked(Context context, boolean restoreRuntime) throws Exception {
        MemoryRuntimeProfiler profiler = MemoryRuntimeProfiler.start();
        Identity identity = readIdentity(context);
        long versionCode = getVersionCode(context);
        File baseDir = context.getDir("app_dex", Context.MODE_PRIVATE);
        String cacheName = "v" + versionCode + "-" + identity.root.substring(0, 16);
        File cacheDir = new File(baseDir, cacheName);
        if (profiler != null) profiler.stage("cache_identity", identity.count, 0);

        if (!validate(cacheDir, identity)) {
            if (cacheDir.exists()) removeInvalidCache(cacheDir);
            return publish(context, identity, cacheDir);
        }
        if (profiler != null) profiler.stage("cache_dex_hash", identity.count, 0);
        if (restoreRuntime) Ld.initializeEmbeddedRuntime(context);
        if (profiler != null) profiler.stage(restoreRuntime ? "cache_runtime" : "cache_runtime_deferred", identity.count, 0);
        return files(cacheDir, identity.count);
    }

    private static FileOutputStream openLock(Context context) throws Exception {
        // 锁文件独立于版本目录和清理范围，避免锁定的文件被删除后出现第二把锁。
        File directory = context.getDir("mocika_locks", Context.MODE_PRIVATE);
        File lock = new File(directory, "dex.lock");
        if (!isDirectChild(directory, lock) || lock.length() != 0) throw new SecurityException("C13");
        // 文件始终为空。关闭流时关联通道也会关闭并释放锁，包括从异常路径返回时。
        return new FileOutputStream(lock);
    }

    private static List<File> publish(Context context, Identity identity, File cacheDir) throws Exception {
        File baseDir = cacheDir.getParentFile();
        String cacheName = cacheDir.getName();
        File temporary = new File(baseDir, cacheName + ".tmp");
        if (temporary.exists() && !deleteRecursive(temporary)) {
            throw new SecurityException("C02");
        }
        if (!temporary.mkdirs()) throw new SecurityException("C03");
        try {
            if (Ld.extractDexDirectory(context, temporary) != identity.count) {
                throw new SecurityException("C01");
            }
            if (!validateDexFiles(temporary, identity)) {
                deleteRecursive(temporary);
                throw new SecurityException("C05");
            }
            File done = new File(temporary, DONE);
            if (!done.createNewFile() || !done.setReadOnly()) {
                deleteRecursive(temporary);
                throw new SecurityException("C06");
            }
            if (cacheDir.exists() && !deleteRecursive(cacheDir)) {
                deleteRecursive(temporary);
                throw new SecurityException("C07");
            }
            if (!temporary.renameTo(cacheDir)) {
                deleteRecursive(temporary);
                throw new SecurityException("C08");
            }
            cleanOldCaches(baseDir, cacheName);
            return files(cacheDir, identity.count);
        } finally {
            // 失败只清理临时目录；完整摘要和 .done 校验通过后才发布。
            if (temporary.exists() && !deleteRecursive(temporary)) Log.w(TAG, "C12");
        }
    }

    static void wipe(byte[][] dexes) {
        if (dexes != null) for (byte[] dex : dexes) {
            if (dex != null) java.util.Arrays.fill(dex, (byte) 0);
        }
    }

    static synchronized void clear(Context context) throws Exception {
        File directory = context.getDir("app_dex", Context.MODE_PRIVATE);
        if (!isDirectChild(new File(context.getApplicationInfo().dataDir), directory)) {
            throw new SecurityException("C13");
        }
        try (FileOutputStream file = openLock(context)) {
            file.getChannel().lock();
            File[] children = directory.listFiles();
            if (children == null) throw new SecurityException("C13");
            for (File child : children) removeInvalidCache(child);
        }
    }

    static boolean validate(File cacheDir, Identity identity) throws Exception {
        if (!cacheDir.isDirectory() || !isDirectChild(cacheDir.getParentFile(), cacheDir)) return false;
        File[] children = cacheDir.listFiles();
        if (children == null) return false;
        int payloadEntries = 0;
        for (File child : children) {
            if (!isDirectChild(cacheDir, child)) return false;
            // ART 可在 DEX 旁生成 oat/；它不属于加密载荷清单，也不参与根摘要。
            if ("oat".equals(child.getName())) {
                if (!child.isDirectory()) return false;
            } else {
                payloadEntries++;
            }
        }
        if (payloadEntries != identity.count + 1) return false;
        File done = new File(cacheDir, DONE);
        return done.isFile() && validateDexFiles(cacheDir, identity);
    }

    private static boolean validateDexFiles(File directory, Identity identity) throws Exception {
        for (int i = 0; i < identity.count; i++) {
            File file = new File(directory, fileName(i));
            if (!file.isFile() || !isDirectChild(directory, file) || file.canWrite()) return false;
        }
        return calculateRoot(directory, identity.schema, identity.count).equals(identity.root);
    }

    static String calculateRoot(File directory, int schema, int count) throws Exception {
        MessageDigest root = MessageDigest.getInstance("SHA-256");
        updateInt(root, schema);
        updateInt(root, count);
        for (int i = 0; i < count; i++) {
            File file = new File(directory, fileName(i));
            String originalName = i == 0 ? "classes.dex" : "classes" + (i + 1) + ".dex";
            updateInt(root, i + 1);
            byte[] name = originalName.getBytes("UTF-8");
            updateInt(root, name.length);
            root.update(name);
            updateLong(root, file.length());
            root.update(digestFile(file));
        }
        return hex(root.digest());
    }

    private static byte[] digestFile(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (FileInputStream stream = new FileInputStream(file)) {
            byte[] buffer = new byte[BUFFER_SIZE];
            int read;
            while ((read = stream.read(buffer)) != -1) digest.update(buffer, 0, read);
        }
        return digest.digest();
    }

    private static Identity readIdentity(Context context) throws Exception {
        ApplicationInfo info = context.getPackageManager().getApplicationInfo(
                context.getPackageName(), PackageManager.GET_META_DATA);
        Bundle metadata = info.metaData;
        if (metadata == null) throw new SecurityException("C09");
        // 所有文件加载入口共用此处；组件工厂缺失时也不能把必须内存模式降级。
        if (metadata.getBoolean("dev.mocika.shield.MEMORY_DEX_REQUIRED", false)) {
            throw new SecurityException("R16");
        }
        int schema = metadata.getInt(KEY_SCHEMA, -1);
        int count = metadata.getInt(KEY_COUNT, -1);
        String root = metadata.getString(KEY_ROOT);
        if (schema != SCHEMA || count <= 0 || root == null || !root.matches("[0-9a-f]{64}")) {
            throw new SecurityException("C10");
        }
        return new Identity(schema, count, root);
    }

    private static List<File> files(File directory, int count) {
        List<File> result = new ArrayList<>(count);
        for (int i = 0; i < count; i++) result.add(new File(directory, fileName(i)));
        return result;
    }

    private static String fileName(int zeroBasedIndex) {
        return "c" + (zeroBasedIndex + 1) + ".dex";
    }

    static boolean isDirectChild(File parent, File child) throws Exception {
        if (parent == null) return false;
        File canonical = child.getCanonicalFile();
        return canonical.getParentFile().equals(parent.getCanonicalFile())
                && canonical.getName().equals(child.getName());
    }

    private static void cleanOldCaches(File baseDir, String keepName) {
        File[] children = baseDir.listFiles();
        if (children == null) return;
        for (File child : children) {
            if (!child.getName().equals(keepName) && !deleteRecursive(child)) {
                Log.w(TAG, "C12");
            }
        }
    }

    static boolean deleteRecursive(File file) {
        boolean success = true;
        try {
            // 只删除链接本身，不能沿缓存中的链接递归到其他目录。
            if (file.isDirectory() && isDirectChild(file.getParentFile(), file)) {
                File[] children = file.listFiles();
                if (children != null) for (File child : children) success &= deleteRecursive(child);
            }
        } catch (Exception error) {
            return false;
        }
        return file.delete() && success;
    }

    static void removeInvalidCache(File cacheDir) {
        if (!deleteRecursive(cacheDir)) throw new SecurityException("C11");
    }

    private static long getVersionCode(Context context) throws Exception {
        PackageInfo info = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
        return android.os.Build.VERSION.SDK_INT >= 28 ? info.getLongVersionCode() : info.versionCode;
    }

    private static void updateInt(MessageDigest digest, int value) {
        digest.update(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array());
    }

    private static void updateLong(MessageDigest digest, long value) {
        digest.update(ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array());
    }

    static String hex(byte[] bytes) {
        StringBuilder output = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) output.append(String.format("%02x", value & 0xff));
        return output.toString();
    }

    static final class Identity {
        final int schema;
        final int count;
        final String root;

        Identity(int schema, int count, String root) {
            this.schema = schema;
            this.count = count;
            this.root = root;
        }
    }
}
