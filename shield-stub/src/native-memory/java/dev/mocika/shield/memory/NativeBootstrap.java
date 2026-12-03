package dev.mocika.shield.memory;

/** 单独编入内存业务加载器，确保 NDK 与 ART 在同一库命名空间中工作。 */
public final class NativeBootstrap {
    static { System.loadLibrary("mocikafdbootstrap"); }
    private NativeBootstrap() {}
    public static native void load(String name, byte[] image);
}
