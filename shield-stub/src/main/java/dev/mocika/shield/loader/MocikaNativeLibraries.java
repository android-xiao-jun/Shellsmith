package dev.mocika.shield.loader;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.os.Build;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.DataInputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.InvocationTargetException;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Materializes selected encrypted business SOs before application classes can load them. */
public final class MocikaNativeLibraries {
    private static final String KEY_TABLE = "protector/mocika-sokeys.bin";
    private static final String CACHE_MANIFEST = "manifest.txt";
    private static final int MAX_TABLE = 1024 * 1024;
    private static final int MAX_SO = 32 * 1024 * 1024;
    private static volatile File preparedDirectory;
    private static String preparedAbi;
    private static final Set<String> preparedNames = new LinkedHashSet<>();
    /** 密钥表声明的全部受保护库名；同名明文文件绝不能回退到未认证加载。 */
    private static final Set<String> protectedNames = new LinkedHashSet<>();

    private MocikaNativeLibraries() {}

    /** 归档引用只返回逻辑库名；System.loadLibrary 仍由原业务类调用，保留 JNI 归属。 */
    public static synchronized String archiveLibrary(ClassLoader loader, String path) {
        if (Build.VERSION.SDK_INT < 21) return null;
        if (loader instanceof DeferredPayloadClassLoader) loader = ((DeferredPayloadClassLoader) loader).payloadLoader();
        if (path == null) return null;
        String name = new File(path).getName();
        boolean protectedName = protectedNames.contains(name) || preparedNames.contains(name)
                || (loader instanceof MemoryLoader && ((MemoryLoader) loader).names.contains(name));
        try {
            String reference;
            if (loader instanceof MemoryLoader) {
                MemoryLoader memory = (MemoryLoader) loader;
                reference = ArchiveReference.read(new File(memory.context.getApplicationInfo().dataDir), memory.names, path);
            } else {
                File directory = preparedDirectory;
                if (directory == null || !(loader instanceof dalvik.system.BaseDexClassLoader)) {
                    if (protectedName) throw new SecurityException("N96");
                    return null;
                }
                Object list = findField(loader.getClass(), "pathList").get(loader);
                Object paths = findField(list.getClass(), "nativeLibraryDirectories").get(list);
                boolean installed = paths instanceof List ? ((List<?>) paths).contains(directory)
                        : paths instanceof File[] && Arrays.asList((File[]) paths).contains(directory);
                reference = installed
                        ? ArchiveReference.read(directory.getParentFile().getParentFile(), preparedNames, path)
                        : null;
            }
            // 受保护库只接受 MSNR 归档引用；应用私有目录中的同名旧 ELF 不是认证输入。
            if (reference == null && protectedName) throw new SecurityException("N96");
            return reference;
        } catch (SecurityException error) { throw error;
        } catch (Exception error) { throw new SecurityException("N95"); }
    }

    /**
     * 返回受保护库在私有目录中的绝对路径，供业务类的 System.loadLibrary 分派使用。
     * 不依赖 ClassLoader 的 nativeLibraryDirectories，避免自定义加载器绕过私有目录。
     */
    public static synchronized String libraryPath(ClassLoader loader, String name) {
        if (Build.VERSION.SDK_INT < 21 || name == null || name.isEmpty()) return null;
        File directory = preparedDirectory;
        if (directory == null) return null;
        String filename;
        try {
            filename = System.mapLibraryName(name);
        } catch (Exception error) {
            return null;
        }
        if (!protectedNames.contains(filename)) return null;
        File target = new File(directory, filename);
        try {
            if (!target.isFile()) throw new SecurityException("N96");
            String root = directory.getCanonicalPath() + File.separator;
            String path = target.getCanonicalPath();
            if (!path.startsWith(root)) throw new SecurityException("N96");
            return path;
        } catch (SecurityException error) {
            throw error;
        } catch (Exception error) {
            throw new SecurityException("N95");
        }
    }

    /** 隔离 API 21 的描述符接口，兼容资源的旧系统路径不加载此类。 */
    private static final class ArchiveReference {
        static String read(File dataRoot, Set<String> names, String path) throws Exception {
            File file = new File(path);
            String name = file.getName();
            if (!file.isAbsolute() || !names.contains(name) || !name.startsWith("lib") || !name.endsWith(".so")) return null;
            String root = dataRoot.getCanonicalPath() + File.separator;
            if (!file.getCanonicalPath().startsWith(root)) return null;
            // 不跟随叶子链接，不阻塞于 FIFO；引用不含明文代码，实际镜像由 PSO4 认证。
            java.io.FileDescriptor fd = android.system.Os.open(path,
                    android.system.OsConstants.O_RDONLY | android.system.OsConstants.O_CLOEXEC
                    | android.system.OsConstants.O_NOFOLLOW | android.system.OsConstants.O_NONBLOCK, 0);
            try (FileInputStream stream = new FileInputStream(fd);
                    DataInputStream input = new DataInputStream(stream)) {
                android.system.StructStat stat = android.system.Os.fstat(fd);
                if (!android.system.OsConstants.S_ISREG(stat.st_mode) || stat.st_size < 4) return null;
                if (input.readInt() != 0x4d534e52) return null;
                if (stat.st_size != 40 || input.readInt() != 1) throw new SecurityException("N95");
                byte[] expected = java.security.MessageDigest.getInstance("SHA-256")
                        .digest(name.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                byte[] digest = new byte[32]; input.readFully(digest);
                if (!java.security.MessageDigest.isEqual(expected, digest) || input.read() != -1) {
                    throw new SecurityException("N95");
                }
                return name.substring(3, name.length() - 3);
            } finally {
                // Android 的 FileInputStream(fd) 不接管描述符，创建者负责关闭。
                if (fd.valid()) android.system.Os.close(fd);
            }
        }

    }

    static boolean memoryRequired(Context context) throws Exception {
        ApplicationInfo info = context.getPackageManager().getApplicationInfo(
                context.getPackageName(), android.content.pm.PackageManager.GET_META_DATA);
        return info.metaData != null && info.metaData.getBoolean("dev.mocika.shield.NATIVE_MEMORY", false);
    }

    static ClassLoader memoryLoader(Context context, ByteBuffer[] buffers, ClassLoader parent,
            MemoryRuntimeProfiler profiler)
            throws Exception {
        if (Build.VERSION.SDK_INT < 31) throw new SecurityException("N88");
        byte[] table = readOptionalAsset(context, KEY_TABLE, MAX_TABLE);
        String[] names = table == null ? new String[0] : Ld.w(table);
        if (names == null) throw new SecurityException("N51");
        publishProtectedNames(names);
        String abi = names.length == 0 ? null : findAbi(context.getApplicationInfo(), names);
        byte[] bridge = readOptionalAsset(context, "protector/mocika-fd-bootstrap.dex", MAX_TABLE);
        if (bridge == null || bridge.length < 8 || bridge[0] != 'd' || bridge[1] != 'e'
                || bridge[2] != 'x' || bridge[3] != '\n') throw new SecurityException("N88");
        File old = context.getDir("mocika_native", Context.MODE_PRIVATE);
        if (!DexCache.isDirectChild(new File(context.getApplicationInfo().dataDir), old)) {
            throw new SecurityException("N93");
        }
        File[] files = old.listFiles();
        if (files == null) throw new SecurityException("N93");
        for (File file : files) if (!DexCache.deleteRecursive(file)) throw new SecurityException("N93");
        if (profiler != null) profiler.stage("native_so_metadata", buffers.length, 0);
        ByteBuffer[] combined = Arrays.copyOf(buffers, buffers.length + 1);
        combined[buffers.length] = ByteBuffer.wrap(bridge);
        MemoryLoader loader = new MemoryLoader(context, parent, abi, names);
        DexInjector.injectMemory(loader, combined);
        loader.ready = true;
        if (profiler != null) profiler.stage("memory_dex_install", buffers.length, 0);
        return loader;
    }

    /** 按需处理受保护库；JNI 桥也由本加载器定义，使 ART 与 NDK 复用同一命名空间。 */
    private static final class MemoryLoader extends dalvik.system.DexClassLoader {
        private final Context context;
        private final String abi;
        private final Set<String> names = new LinkedHashSet<>();
        private final Set<String> loaded = new LinkedHashSet<>();
        private final Set<String> loading = new LinkedHashSet<>();
        private Method bridge;
        private volatile boolean ready;
        private Object parentPathList, parentElements;
        private Field parentPathListField, parentElementsField;
        private Method parentFindLoadedClass;
        private volatile String[] parentClasses;

        MemoryLoader(Context context, ClassLoader parent, String abi, String[] names) {
            super("", null, searchPath(context), parent);
            this.context = context;
            this.abi = abi;
            this.names.addAll(Arrays.asList(names));
            prepareParentClasses();
        }


        private void prepareParentClasses() {
            ClassLoader parent = getParent();
            if (parent == null || parent.getClass() != dalvik.system.PathClassLoader.class
                    || parent.getParent() != Object.class.getClassLoader()) return;
            try {
                TreeSet<String> classes = new TreeSet<>();
                parentPathListField = findField(parent.getClass(), "pathList");
                parentPathList = parentPathListField.get(parent);
                parentElementsField = findField(parentPathList.getClass(), "dexElements");
                parentElements = parentElementsField.get(parentPathList);
                parentFindLoadedClass = ClassLoader.class.getDeclaredMethod("findLoadedClass", String.class);
                parentFindLoadedClass.setAccessible(true);
                for (Object element : (Object[]) parentElements) {
                    dalvik.system.DexFile dex = (dalvik.system.DexFile)
                            findField(element.getClass(), "dexFile").get(element);
                    if (dex != null) collectClasses(dex, classes);
                }
                ApplicationInfo info = context.getPackageManager().getApplicationInfo(
                        context.getPackageName(), android.content.pm.PackageManager.GET_SHARED_LIBRARY_FILES);
                if (info.sharedLibraryFiles != null) for (String path : info.sharedLibraryFiles) {
                    byte[] magic = new byte[4];
                    try (DataInputStream input = new DataInputStream(new FileInputStream(path))) {
                        input.readFully(magic);
                    }
                    if (magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') continue;
                    dalvik.system.DexFile dex = new dalvik.system.DexFile(path);
                    try { collectClasses(dex, classes); } finally { dex.close(); }
                }
                parentClasses = classes.toArray(new String[0]);
            } catch (Exception | LinkageError unavailable) {
                // ponytail: 只优化可完整枚举的静态父路径；未知加载器和系统限制保留父优先流程。
                parentClasses = null;
            }
        }

        private static void collectClasses(dalvik.system.DexFile dex, Set<String> classes) {
            Enumeration<String> entries = dex.entries();
            while (entries.hasMoreElements()) classes.add(entries.nextElement());
        }

        @Override protected Class<?> loadClass(String name, boolean resolve)
                throws ClassNotFoundException {
            // 移交期间让后台校验等待业务 DEX 就绪；后续加载不保留全局串行锁。
            if (!ready) synchronized (this) { return super.loadClass(name, resolve); }
            String[] parentNames = parentClasses;
            if (parentNames == null) return super.loadClass(name, resolve);
            try {
                if (parentPathListField.get(getParent()) != parentPathList
                        || parentElementsField.get(parentPathList) != parentElements) {
                    parentClasses = null;
                    return super.loadClass(name, resolve);
                }
            } catch (IllegalAccessException unavailable) {
                parentClasses = null;
                return super.loadClass(name, resolve);
            }
            if (Arrays.binarySearch(parentNames, name) >= 0) return super.loadClass(name, resolve);
            Class<?> type = findLoadedClass(name);
            if (type == null) {
                try { type = (Class<?>) parentFindLoadedClass.invoke(getParent(), name); }
                catch (ReflectiveOperationException unavailable) {
                    parentClasses = null;
                    return super.loadClass(name, resolve);
                }
            }
            if (type == null) {
                try { type = Class.forName(name, false, null); }
                catch (ClassNotFoundException absentFromBoot) { type = findClass(name); }
            }
            if (resolve) resolveClass(type);
            return type;
        }

        @Override public synchronized String findLibrary(String name) {
            String filename = System.mapLibraryName(name);
            if (!names.contains(filename)) return super.findLibrary(name);
            try {
                loadProtected(filename);
                return filename;
            } catch (SecurityException error) {
                throw error;
            } catch (Exception error) {
                throw new SecurityException("N88", error);
            }
        }

        private void loadProtected(String name) throws Exception {
            if (loaded.contains(name)) return;
            if (abi == null || !loading.add(name)) throw new SecurityException("N89");
            byte[] plain = null;
            try {
                byte[] encrypted = readLibrary(context.getApplicationInfo(), abi, name);
                if (encrypted == null) throw new SecurityException("N88");
                plain = Ld.x(name, encrypted);
                ElfMemoryLayout.Info info = ElfMemoryLayout.inspect(plain);
                if (!name.equals(info.soname)) throw new SecurityException("N92");
                for (String dependency : info.dependencies) {
                    if (names.contains(dependency)) loadProtected(dependency);
                }
                if (bridge == null) bridge = loadClass("dev.mocika.shield.memory.NativeBootstrap")
                        .getMethod("load", String.class, byte[].class);
                try {
                    bridge.invoke(null, name, plain);
                } catch (InvocationTargetException error) {
                    Throwable cause = error.getCause();
                    if (cause instanceof Error) throw (Error) cause;
                    if (cause instanceof Exception) throw (Exception) cause;
                    throw error;
                }
                loaded.add(name);
            } finally {
                if (plain != null) Arrays.fill(plain, (byte) 0);
                loading.remove(name);
            }
        }
    }

    private static synchronized void publishProtectedNames(String[] names) {
        protectedNames.clear();
        if (names != null) protectedNames.addAll(Arrays.asList(names));
    }

    static synchronized void install(Context context, ClassLoader loader) throws Exception {
        if (memoryRequired(context)) {
            if (loader instanceof DeferredPayloadClassLoader) {
                loader = ((DeferredPayloadClassLoader) loader).payloadLoader();
            }
            if (!(loader instanceof MemoryLoader)) throw new SecurityException("N88");
            return;
        }
        File directory = prepare(context);
        if (directory == null) return;
        prependNativeDirectory(loader, directory);
    }

    static synchronized File prepare(Context context) throws Exception {
        MemoryRuntimeProfiler profiler = MemoryRuntimeProfiler.start();
        if (memoryRequired(context)) throw new SecurityException("N88");
        byte[] table = readOptionalAsset(context, KEY_TABLE, MAX_TABLE);
        if (table == null) {
            publishProtectedNames(new String[0]);
            return null;
        }
        String[] names = Ld.w(table);
        if (names == null || names.length == 0) throw new SecurityException("N51");
        publishProtectedNames(names);
        if (profiler != null) profiler.stage("so_key_table", names.length, table.length);

        ApplicationInfo info = context.getApplicationInfo();
        String abi = findAbi(info, names);
        if (abi == null) {
            // The APK may contain protected libraries for a different ABI only.
            return preparedDirectory;
        }
        if (preparedAbi != null && !preparedAbi.equals(abi)) {
            throw new SecurityException("N65");
        }
        // 缓存目录绑定版本、ABI 和密钥表摘要；换表或升级不会复用旧明文缓存。
        String tableHash = sha256Hex(table).substring(0, 16);
        File cacheRoot = context.getDir("mocika_native", Context.MODE_PRIVATE);
        File root = new File(cacheRoot, "mn-" + getVersionCode(context) + "-" + abi + "-" + tableHash);
        if (!root.isDirectory() && !root.mkdirs()) throw new SecurityException("N52");
        Map<String, String> previous = readManifest(root);
        if (profiler != null) profiler.stage("so_cache_index", names.length, 0);
        Map<String, String> digests = cachedDigests(root, names, previous);
        if (profiler != null) profiler.stage("so_cache_hash", digests.size(), 0);
        Map<String, String> current = new LinkedHashMap<>();
        int written = 0;
        for (String name : names) {
            File target = new File(root, name);
            if (preparedNames.contains(name) && target.isFile()) {
                if (previous.containsKey(name)) current.put(name, previous.get(name));
                continue;
            }
            String cached = previous.get(name);
            if (cached != null && target.isFile() && target.length() <= MAX_SO) {
                if (cached.equals(digests.get(name))) {
                    current.put(name, cached);
                    preparedNames.add(name);
                    continue;
                }
                if (!target.delete()) throw new SecurityException("N67");
            }
            byte[] encrypted = readLibrary(info, abi, name);
            if (encrypted == null) continue;
            byte[] plain = Ld.x(name, encrypted);
            try {
                if (plain == null || plain.length == 0) throw new SecurityException("N53");
                writeAtomically(root, name, plain);
                current.put(name, sha256Hex(plain));
            } finally {
                if (plain != null) java.util.Arrays.fill(plain, (byte) 0);
            }
            preparedNames.add(name);
            written++;
        }
        if (!current.equals(previous)) writeManifest(root, current);
        if (profiler != null) profiler.stage("so_cache_complete", written, 0);
        cleanupOldRoots(cacheRoot, root);
        // 全量缓存命中时 written==0，但仍必须把目录加入 native 搜索路径；
        // 否则 loadLibrary 会落到 APK 中仍是密文的同名库并触发 SIGILL。
        if (current.isEmpty() && preparedDirectory == null) return null;
        preparedAbi = abi;
        // findLibrary 与 libraryPath 使用同一路径身份，避免同一库重复执行 JNI_OnLoad。
        preparedDirectory = root.getCanonicalFile();
        return preparedDirectory;
    }

    /** 只并行读取有大小上限的缓存；全部摘要成功后仍逐库比对，不提前发布目录。 */
    private static Map<String, String> cachedDigests(File root, String[] names,
            Map<String, String> previous) throws Exception {
        List<java.util.concurrent.Callable<String>> tasks = new ArrayList<>();
        List<String> pending = new ArrayList<>();
        for (String name : names) {
            File target = new File(root, name);
            if (preparedNames.contains(name) || !previous.containsKey(name)
                    || !target.isFile() || target.length() > MAX_SO) continue;
            pending.add(name);
            tasks.add(() -> {
                try (FileInputStream input = new FileInputStream(target)) {
                    return sha256Hex(input, target.length());
                }
            });
        }
        Map<String, String> result = new LinkedHashMap<>();
        if (tasks.isEmpty()) return result;
        // ponytail: 最多四个读取任务，避免按库开线程；若介质实测退化，再按设备证据收紧上限。
        java.util.concurrent.ExecutorService workers = java.util.concurrent.Executors.newFixedThreadPool(
                Math.min(tasks.size(), Math.min(4, Runtime.getRuntime().availableProcessors())));
        try {
            List<java.util.concurrent.Future<String>> values = workers.invokeAll(tasks);
            for (int i = 0; i < pending.size(); i++) result.put(pending.get(i), values.get(i).get());
            return result;
        } finally {
            workers.shutdownNow();
        }
    }

    static String searchPath(Context context) {
        Set<String> paths = new LinkedHashSet<>();
        File protectedRoot = preparedDirectory;
        if (protectedRoot != null) paths.add(protectedRoot.getAbsolutePath());
        ApplicationInfo info = context.getApplicationInfo();
        if (info.nativeLibraryDir != null && !info.nativeLibraryDir.isEmpty()) {
            paths.add(info.nativeLibraryDir);
        }
        for (String archive : apkPaths(info)) {
            for (String abi : processAbis()) {
                if (abi != null && !abi.isEmpty()) paths.add(archive + "!/lib/" + abi);
            }
        }
        StringBuilder value = new StringBuilder();
        for (String path : paths) {
            if (value.length() > 0) value.append(File.pathSeparatorChar);
            value.append(path);
        }
        return value.toString();
    }

    private static String findAbi(ApplicationInfo info, String[] names) throws Exception {
        List<String> archives = apkPaths(info);
        for (String abi : processAbis()) {
            if (abi == null || abi.isEmpty()) continue;
            for (String name : names) {
                File extracted = info.nativeLibraryDir == null
                        ? null : new File(info.nativeLibraryDir, name);
                if (extracted != null && extracted.isFile()) return abi;
            }
            // 归档只打开一次；归档内 SO 名称查找复用同一份 ZIP 目录。
            for (String archive : archives) {
                try (ZipFile zip = new ZipFile(archive)) {
                    for (String name : names) {
                        if (zip.getEntry("lib/" + abi + "/" + name) != null) {
                            return abi;
                        }
                    }
                }
            }
        }
        return null;
    }

    private static String[] processAbis() {
        return Build.VERSION.SDK_INT < 23 ? Build.SUPPORTED_ABIS
                : android.os.Process.is64Bit() ? Build.SUPPORTED_64_BIT_ABIS : Build.SUPPORTED_32_BIT_ABIS;
    }

    private static byte[] readLibrary(ApplicationInfo info, String abi, String name)
            throws Exception {
        if (info.nativeLibraryDir != null) {
            File extracted = new File(info.nativeLibraryDir, name);
            if (extracted.isFile()) {
                try (InputStream input = new FileInputStream(extracted)) {
                    return readSized(input, extracted.length());
                }
            }
        }
        for (String archive : apkPaths(info)) {
            try (ZipFile zip = new ZipFile(archive)) {
                ZipEntry entry = zip.getEntry("lib/" + abi + "/" + name);
                if (entry == null) continue;
                try (InputStream input = zip.getInputStream(entry)) {
                    return readSized(input, entry.getSize());
                }
            }
        }
        return null;
    }

    private static List<String> apkPaths(ApplicationInfo info) {
        Set<String> paths = new LinkedHashSet<>();
        if (info.sourceDir != null && !info.sourceDir.isEmpty()) paths.add(info.sourceDir);
        if (Build.VERSION.SDK_INT >= 21 && info.splitSourceDirs != null) {
            for (String split : info.splitSourceDirs) {
                if (split != null && !split.isEmpty()) paths.add(split);
            }
        }
        return new ArrayList<>(paths);
    }

    static void prependNativeDirectory(ClassLoader loader, File directory)
            throws Exception {
        Object pathList = findField(loader.getClass(), "pathList").get(loader);
        Field nativeDirectories = findField(pathList.getClass(), "nativeLibraryDirectories");
        Object current = nativeDirectories.get(pathList);
        List<File> combined = new ArrayList<>();
        combined.add(directory);
        if (current instanceof List) {
            for (Object item : (List<?>) current) {
                if (item instanceof File && !directory.equals(item)) combined.add((File) item);
            }
            nativeDirectories.set(pathList, combined);
        } else if (current instanceof File[]) {
            File[] old = (File[]) current;
            List<File> unique = new ArrayList<>();
            unique.add(directory);
            for (File file : old) if (!directory.equals(file)) unique.add(file);
            File[] updated = unique.toArray(new File[0]);
            nativeDirectories.set(pathList, updated);
            combined.clear();
            for (File file : updated) combined.add(file);
        } else {
            throw new SecurityException("N55");
        }

        if (Build.VERSION.SDK_INT >= 23) {
            Field elements = findField(pathList.getClass(), "nativeLibraryPathElements");
            List<File> all = new ArrayList<>(combined);
            try {
                Object system = findField(pathList.getClass(), "systemNativeLibraryDirectories")
                        .get(pathList);
                if (system instanceof List) {
                    for (Object item : (List<?>) system) if (item instanceof File) all.add((File) item);
                }
            } catch (NoSuchFieldException ignored) {}
            Method make = findSingleListMethod(pathList.getClass(), "makePathElements");
            Object generated = make.invoke(pathList, all);
            if (generated == null || !generated.getClass().isArray()
                    || Array.getLength(generated) == 0) throw new SecurityException("N56");
            elements.set(pathList, generated);
        }
    }

    private static Method findSingleListMethod(Class<?> type, String name)
            throws NoSuchMethodException {
        for (Class<?> current = type; current != null; current = current.getSuperclass()) {
            for (Method method : current.getDeclaredMethods()) {
                Class<?>[] parameters = method.getParameterTypes();
                if (method.getName().equals(name) && parameters.length == 1
                        && List.class.isAssignableFrom(parameters[0])) {
                    method.setAccessible(true);
                    return method;
                }
            }
        }
        throw new NoSuchMethodException(name);
    }

    private static Field findField(Class<?> type, String name) throws NoSuchFieldException {
        for (Class<?> current = type; current != null; current = current.getSuperclass()) {
            try {
                Field field = current.getDeclaredField(name);
                field.setAccessible(true);
                return field;
            } catch (NoSuchFieldException ignored) {}
        }
        throw new NoSuchFieldException(name);
    }

    private static byte[] readOptionalAsset(Context context, String path, int maximum)
            throws Exception {
        InputStream input;
        try {
            input = context.getAssets().open(path);
        } catch (java.io.FileNotFoundException absent) {
            return null;
        }
        try (InputStream stream = input) {
            return readBounded(stream, maximum);
        }
    }

    private static byte[] readBounded(InputStream input, int maximum) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream(8192);
        byte[] buffer = new byte[64 * 1024];
        int read;
        while ((read = input.read(buffer)) != -1) {
            output.write(buffer, 0, read);
            if (output.size() > maximum) throw new SecurityException("N57");
        }
        return output.toByteArray();
    }

    /** 已知大小的库只分配一次；同时拒绝截断、超额和读取中变化的文件。 */
    private static byte[] readSized(InputStream input, long size) throws Exception {
        if (size < 0 || size > MAX_SO) throw new SecurityException("N64");
        byte[] bytes = new byte[(int) size];
        new DataInputStream(input).readFully(bytes);
        if (input.read() != -1) throw new SecurityException("N57");
        return bytes;
    }

    private static Map<String, String> readManifest(File root) {
        Map<String, String> values = new LinkedHashMap<>();
        File file = new File(root, CACHE_MANIFEST);
        long size = file.length();
        if (!file.isFile() || size > 1024 * 1024 + 70) return values;
        try {
            byte[] encoded;
            try (FileInputStream input = new FileInputStream(file)) {
                encoded = readSized(input, size);
            }
            String text = new String(encoded, java.nio.charset.StandardCharsets.US_ASCII);
            int end = text.indexOf('\n');
            // 旧清单没有认证头，按缓存未命中重建，不能回退到只比较本地摘要。
            if (end != 69 || !text.startsWith("NSC1 ")) return values;
            byte[] body = Arrays.copyOfRange(encoded, end + 1, encoded.length);
            byte[] expected = digestHex(Ld.ab(root.getName(), body))
                    .getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            if (!MessageDigest.isEqual(text.substring(5, end)
                    .getBytes(java.nio.charset.StandardCharsets.US_ASCII), expected)) return values;
            for (String line : new String(body, java.nio.charset.StandardCharsets.US_ASCII).split("\n")) {
                int space = line.indexOf(' ');
                if (space != 64 || line.length() <= 65) continue;
                String hash = line.substring(0, 64);
                String name = line.substring(65);
                if (hash.matches("[0-9a-f]{64}") && name.matches("lib[A-Za-z0-9_.+\\-]+\\.so")) {
                    values.put(name, hash);
                }
            }
        } catch (Exception ignored) {
            values.clear();
            // 缓存清单损坏时按无缓存处理，后续重新解密并原子替换。
        }
        return values;
    }

    private static void writeManifest(File root, Map<String, String> values) throws Exception {
        StringBuilder text = new StringBuilder(values.size() * 96);
        for (Map.Entry<String, String> entry : values.entrySet()) {
            text.append(entry.getValue()).append(' ').append(entry.getKey()).append('\n');
        }
        byte[] body = text.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] header = ("NSC1 " + digestHex(Ld.ab(root.getName(), body)) + "\n")
                .getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        File temporary = File.createTempFile("manifest-", ".tmp", root);
        boolean published = false;
        try {
            try (FileOutputStream output = new FileOutputStream(temporary)) {
                output.write(header);
                output.write(body);
                output.flush();
                output.getFD().sync();
            }
            published = temporary.renameTo(new File(root, CACHE_MANIFEST));
            if (!published) throw new SecurityException("N68");
        } finally {
            if (!published && !temporary.delete()) throw new SecurityException("N68");
        }
    }

    private static void cleanupOldRoots(File cacheRoot, File current) throws Exception {
        File[] children = cacheRoot.listFiles();
        if (children == null) return;
        String rootPath = cacheRoot.getCanonicalPath() + File.separator;
        for (File child : children) {
            if (child.equals(current) || !child.getName().startsWith("mn-")) continue;
            if (!child.getCanonicalPath().startsWith(rootPath)) throw new SecurityException("N93");
            if (!DexCache.deleteRecursive(child)) throw new SecurityException("N93");
        }
    }

    private static String sha256Hex(byte[] data) throws Exception {
        return digestHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    /** 缓存命中只需摘要；保留完整字节校验和长度边界，避免整库数组及未关闭的流。 */
    private static String sha256Hex(InputStream input, long size) throws Exception {
        if (size < 0 || size > MAX_SO) throw new SecurityException("N64");
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[64 * 1024];
        try {
            DataInputStream stream = new DataInputStream(input);
            for (long remaining = size; remaining > 0;) {
                int count = (int) Math.min(buffer.length, remaining);
                stream.readFully(buffer, 0, count);
                digest.update(buffer, 0, count);
                remaining -= count;
            }
            if (stream.read() != -1) throw new SecurityException("N57");
            return digestHex(digest.digest());
        } finally {
            Arrays.fill(buffer, (byte) 0);
        }
    }

    private static String digestHex(byte[] digest) {
        char[] text = new char[digest.length * 2];
        final char[] digits = "0123456789abcdef".toCharArray();
        for (int i = 0; i < digest.length; i++) {
            int value = digest[i] & 0xff;
            text[i * 2] = digits[value >>> 4];
            text[i * 2 + 1] = digits[value & 0x0f];
        }
        return new String(text);
    }

    private static void writeAtomically(File root, String name, byte[] bytes) throws Exception {
        if (!name.matches("lib[A-Za-z0-9_.+\\-]+\\.so") || bytes.length > MAX_SO) {
            throw new SecurityException("N58");
        }
        File target = new File(root, name);
        if (!target.getCanonicalFile().getParentFile().equals(root.getCanonicalFile())) {
            throw new SecurityException("N59");
        }
        // 各进程使用独立文件；在已打开的描述符上写入只读库，再原子替换，保留旧映射。
        File temporary = File.createTempFile("mn-", ".tmp", root);
        boolean published = false;
        try {
            try (FileOutputStream output = new FileOutputStream(temporary)) {
                if (!temporary.setReadable(false, false) || !temporary.setExecutable(false, false)
                        || !temporary.setReadable(true, true) || !temporary.setExecutable(true, true)
                        || !temporary.setReadOnly()) throw new SecurityException("N60");
                output.write(bytes);
                output.flush();
                output.getFD().sync();
            }
            published = temporary.renameTo(target);
            if (!published) throw new SecurityException("N62");
        } finally {
            if (!published && !temporary.delete()) throw new SecurityException("N66");
        }
    }

    private static long getVersionCode(Context context) throws Exception {
        PackageInfo info = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
        return Build.VERSION.SDK_INT >= 28 ? info.getLongVersionCode() : info.versionCode;
    }

}
