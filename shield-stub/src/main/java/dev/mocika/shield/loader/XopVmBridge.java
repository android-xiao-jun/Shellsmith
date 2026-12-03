package dev.mocika.shield.loader;

/** 所有 PVM2 跳板共用的入口，固定业务加载器并保留调用线程原上下文。 */
public final class XopVmBridge {
    private static volatile ClassLoader payloadLoader;

    private XopVmBridge() {}

    static synchronized void installClassLoader(ClassLoader loader) {
        if (loader == null || (payloadLoader != null && payloadLoader != loader)) {
            throw new SecurityException("V01");
        }
        payloadLoader = loader;
    }

    public static Object interpret(int dexIndex, int methodIndex, Object[] args) {
        ClassLoader loader = payloadLoader;
        Thread thread = Thread.currentThread();
        ClassLoader previous = thread.getContextClassLoader();
        if (loader == null || loader == previous) return Ld.v(dexIndex, methodIndex, args);
        thread.setContextClassLoader(loader);
        try {
            return Ld.v(dexIndex, methodIndex, args);
        } finally {
            thread.setContextClassLoader(previous);
        }
    }
}
