"""用两个独立 JVM 验证首启并发写入、缓存命中和异常退出恢复。"""
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "shield-stub/src/main/java/dev/mocika/shield/loader/DexCache.java"

# 只替换 Android 环境和载荷写入端，目录校验、摘要及发布使用实际 DexCache。
SOURCES = {
    "Context": """package android.content;
import android.content.pm.*;
import java.io.File;
public class Context {
    public static final int MODE_PRIVATE = 0;
    public String getPackageName() { return "test"; }
    public PackageManager getPackageManager() { return new PackageManager(); }
    public ApplicationInfo getApplicationInfo() { return new ApplicationInfo(); }
    public File getDir(String name, int mode) {
        File dir = new File(getApplicationInfo().dataDir, "app_" + name);
        if (!dir.mkdirs() && !dir.isDirectory()) throw new AssertionError();
        return dir;
    }
}""",
    "PackageManager": """package android.content.pm;
public class PackageManager {
    public static final int GET_META_DATA = 128;
    public ApplicationInfo getApplicationInfo(String p, int flags) { return new ApplicationInfo(); }
    public PackageInfo getPackageInfo(String p, int flags) { return new PackageInfo(); }
}""",
    "PackageInfo": """package android.content.pm;
public class PackageInfo { public int versionCode = 1; public long getLongVersionCode() { return 1; } }""",
    "ApplicationInfo": """package android.content.pm;
public class ApplicationInfo {
    public String dataDir = new java.io.File(".").getAbsolutePath();
    public android.os.Bundle metaData = new android.os.Bundle();
}""",
    "Bundle": """package android.os;
public class Bundle {
    public boolean getBoolean(String name, boolean value) { return value; }
    public int getInt(String name, int value) { return 1; }
    public String getString(String name) { return System.getProperty("root"); }
}""",
    "Build": """package android.os;
public class Build { public static class VERSION { public static int SDK_INT = 35; } }""",
    "Log": """package android.util;
public class Log { public static int w(String tag, String message) { throw new AssertionError(message); } }""",
    "Probe": """package dev.mocika.shield.loader;
import android.content.Context;
import java.io.File;
import java.nio.file.*;
class MemoryRuntimeProfiler {
    static MemoryRuntimeProfiler start() { return null; }
    void stage(String name, int count, long bytes) {}
}
class DexInjector {
    static void inject(Context ctx, ClassLoader loader, java.util.List<File> files) throws Exception {
        if (!"first".equals(Probe.mode)) return;
        // Android 9 的 ART 会在打开文件时于同目录短暂创建锁文件。
        Path lock = Files.createFile(Path.of(files.get(0) + ".arm64.flock"));
        Files.createFile(Path.of("opening"));
        while (!Files.exists(Path.of("opened"))) Thread.sleep(10);
        Files.delete(lock);
    }
}
class Ld {
    static boolean initialized;
    static void initializeEmbeddedRuntime(Context ctx) { initialized = true; }
    static int extractDexDirectory(Context ctx, File tmp) throws Exception {
        Files.writeString(Path.of("writers"), "1", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        if ("interrupt".equals(Probe.mode)) Runtime.getRuntime().halt(17);
        if ("first".equals(Probe.mode)) {
            Files.createFile(Path.of("writing"));
            while (!Files.exists(Path.of("resume"))) Thread.sleep(10);
        }
        File dex = new File(tmp, "c1.dex");
        Files.writeString(dex.toPath(), "fixture", StandardOpenOption.CREATE_NEW);
        if (!dex.setReadOnly()) throw new AssertionError();
        return 1;
    }
}
public class Probe {
    static String mode;
    public static void main(String[] args) throws Exception {
        mode = args[0];
        Context ctx = new Context();
        if ("clear".equals(mode)) { DexCache.clear(ctx); return; }
        System.setProperty("root", DexCache.calculateRoot(new File("."), 1, 1));
        if ("second".equals(mode)) Files.createFile(Path.of("started"));
        File dex = DexCache.load(ctx, Probe.class.getClassLoader(), null, null).get(0);
        if (!"fixture".equals(Files.readString(dex.toPath())) || dex.canWrite()
                || !new File(dex.getParentFile(), ".done").isFile()) throw new AssertionError();
        if ("second".equals(mode) && !Ld.initialized) throw new AssertionError("未命中首进程缓存");
    }
}""",
}


def wait_marker(path, proc):
    end = time.monotonic() + 10
    while not path.exists():
        if proc.poll() is not None or time.monotonic() >= end:
            raise AssertionError(f"进程没有进入预期阶段 {path.name}")
        time.sleep(0.01)


def main():
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        for name, source in SOURCES.items():
            (work / f"{name}.java").write_text(source, encoding="utf-8")
        subprocess.run(["javac", "-encoding", "UTF-8", "-d", work, SOURCE,
                        *work.glob("*.java")], check=True, timeout=60)
        java = ["java", "-cp", work, "dev.mocika.shield.loader.Probe"]
        (work / "c1.dex").write_text("fixture")
        interrupted = subprocess.run([*java, "interrupt"], cwd=work, timeout=15)
        if interrupted.returncode != 17:
            raise AssertionError("未模拟写入中断")
        processes = [subprocess.Popen([*java, "first"], cwd=work)]
        try:
            wait_marker(work / "writing", processes[0])
            second = subprocess.Popen([*java, "second"], cwd=work)
            processes.append(second)
            wait_marker(work / "started", second)
            for stage, release in (("writing", "resume"), ("opening", "opened")):
                wait_marker(work / stage, processes[0])
                try:
                    second.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    (work / release).touch()
                else:
                    raise AssertionError(f"首进程仍处于 {stage}，第二个进程已退出")
            if [proc.wait(timeout=15) for proc in processes] != [0, 0]:
                raise AssertionError("并发加载失败")
        finally:
            for proc in processes:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        assert (work / "writers").read_text() == "11"
        assert not list((work / "app_app_dex").glob("*.tmp"))
        subprocess.run([*java, "clear"], check=True, cwd=work, timeout=15)
        assert not list((work / "app_app_dex").iterdir())
        print("通过：异常退出后恢复，两个进程共用一次完整发布，缓存清理无残留")


if __name__ == "__main__":
    main()
