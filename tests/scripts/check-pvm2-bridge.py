#!/usr/bin/env python3
"""用真实 Java 桥与最小 JNI 替身验证外部线程、异常和递归的加载器上下文。"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    check = work / "BridgeCheck.java"
    check.write_text('''package dev.mocika.shield.loader;
class Ld {
    static ClassLoader expected;
    static boolean fail, recursive;
    static Object v(int dex, int method, Object[] args) {
        assert Thread.currentThread().getContextClassLoader() == expected;
        assert dex == 3 && method == 7;
        if (fail) throw new IllegalStateException("test");
        if (recursive) { recursive = false; return XopVmBridge.interpret(dex, method, args); }
        return args;
    }
}
public class BridgeCheck {
    public static void main(String[] args) throws Exception {
        Thread thread = Thread.currentThread();
        ClassLoader previous = thread.getContextClassLoader();
        ClassLoader payload = new ClassLoader(previous) {};
        XopVmBridge.installClassLoader(payload);
        XopVmBridge.installClassLoader(payload);
        Ld.expected = payload;
        Object[] values = {new Object()};
        for (ClassLoader context : new ClassLoader[]{previous, null, payload}) {
            thread.setContextClassLoader(context);
            assert XopVmBridge.interpret(3, 7, values) == values;
            assert thread.getContextClassLoader() == context;
            Ld.recursive = true;
            assert XopVmBridge.interpret(3, 7, values) == values;
            assert thread.getContextClassLoader() == context;
            Ld.fail = true;
            try { XopVmBridge.interpret(3, 7, values); throw new AssertionError(); }
            catch (IllegalStateException expected) {}
            finally { Ld.fail = false; }
            assert thread.getContextClassLoader() == context;
        }
        thread.setContextClassLoader(previous);
        for (ClassLoader rejected : new ClassLoader[]{null, previous}) {
            try { XopVmBridge.installClassLoader(rejected); throw new AssertionError(); }
            catch (SecurityException expected) {}
        }
        Thread worker = new Thread(() -> {
            Thread.currentThread().setContextClassLoader(null);
            assert XopVmBridge.interpret(3, 7, values) == values;
            assert Thread.currentThread().getContextClassLoader() == null;
        });
        final Throwable[] error = new Throwable[1];
        worker.setUncaughtExceptionHandler((t, failure) -> error[0] = failure);
        worker.start(); worker.join();
        if (error[0] != null) throw new AssertionError(error[0]);
        System.out.println("PVM2 桥：错误/空上下文、递归、外部线程、异常恢复及重复安装检查通过");
    }
}''', encoding="utf-8")
    subprocess.run(["javac", "--release", "17", "-d", str(work), str(check),
                    str(root / "shield-stub/src/main/java/dev/mocika/shield/loader/XopVmBridge.java")], check=True)
    subprocess.run(["java", "-ea", "-cp", str(work), "dev.mocika.shield.loader.BridgeCheck"], check=True)
