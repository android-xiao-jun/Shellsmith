package com.yqsh.protector.packer;

import dev.mocika.shield.loader.ElfMemoryLayout;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** 不依赖 Android 或测试框架，检查动态表边界与 32/64 位 SONAME 补齐。 */
public final class NativeMemoryElfCheck {
    private static byte[] fixture(boolean wide) {
        ByteBuffer b = ByteBuffer.allocate(1024).order(ByteOrder.LITTLE_ENDIAN);
        b.put(new byte[]{0x7f,'E','L','F',(byte)(wide ? 2 : 1),1,1});
        b.putShort(16, (short)3);
        b.putShort(18, (short)(wide ? 183 : 40));
        b.putInt(20, 1);
        int phoff = wide ? 64 : 52, phsize = wide ? 56 : 32;
        if (wide) b.putLong(32, phoff); else b.putInt(28, phoff);
        b.putShort(wide ? 52 : 40, (short)(wide ? 64 : 52));
        b.putShort(wide ? 54 : 42, (short)phsize);
        b.putShort(wide ? 56 : 44, (short)2);
        for (int index = 0; index < 2; index++) {
            int p = phoff + index * phsize;
            b.putInt(p, index == 0 ? 1 : 2);
            long offset = index == 0 ? 0 : 512, size = index == 0 ? 1024 : (wide ? 80 : 40);
            if (wide) {
                b.putInt(p + 4, 4); b.putLong(p + 8, offset); b.putLong(p + 16, offset);
                b.putLong(p + 24, offset); b.putLong(p + 32, size); b.putLong(p + 40, size);
                b.putLong(p + 48, 4096);
            } else {
                b.putInt(p + 4, (int)offset); b.putInt(p + 8, (int)offset);
                b.putInt(p + 12, (int)offset); b.putInt(p + 16, (int)size);
                b.putInt(p + 20, (int)size); b.putInt(p + 24, 4); b.putInt(p + 28, 4096);
            }
        }
        byte[] strings = "\0libdependency.so\0".getBytes(StandardCharsets.US_ASCII);
        b.position(768); b.put(strings);
        long[] values = {5,768,10,strings.length,1,1,0x6ffffff9L,1,0,0};
        b.position(512);
        for (long value : values) { if (wide) b.putLong(value); else b.putInt((int)value); }
        return b.array();
    }

    private static void rejected(byte[] bytes) {
        try { ElfMemoryLayout.inspect(bytes); throw new AssertionError("畸形 ELF 被接受"); }
        catch (IllegalArgumentException expected) { assert expected.getMessage().equals("N87"); }
    }

    public static void main(String[] args) throws Exception {
        for (boolean wide : new boolean[]{false,true}) {
            byte[] before = fixture(wide), copy = before.clone();
            ElfMemoryLayout.Info info = ElfMemoryLayout.inspect(before);
            assert info.soname == null && Arrays.equals(info.dependencies, new String[]{"libdependency.so"});
            byte[] output = ElfMemoryLayout.ensureSoname(before, "libprobe.so");
            assert Arrays.equals(before, copy);
            assert ElfMemoryLayout.inspect(output).soname.equals("libprobe.so");
            assert Arrays.equals(ElfMemoryLayout.inspect(output).dependencies, info.dependencies);
            assert ElfMemoryLayout.ensureSoname(output, "libprobe.so") == output;
            try { ElfMemoryLayout.ensureSoname(output,"libother.so"); throw new AssertionError(); }
            catch (IllegalArgumentException expected) { assert expected.getMessage().equals("N87"); }
            for (int length : new int[]{0,16,51,100,600,770}) rejected(Arrays.copyOf(before,length));
            byte[] invalid = before.clone(); invalid[5] = 2; rejected(invalid);
            invalid = before.clone(); invalid[4] = 3; rejected(invalid);
            invalid = before.clone(); ByteBuffer.wrap(invalid).order(ByteOrder.LITTLE_ENDIAN)
                    .putShort(wide ? 56 : 44,(short)0xffff); rejected(invalid);
            invalid = before.clone(); ByteBuffer.wrap(invalid).order(ByteOrder.LITTLE_ENDIAN)
                    .putInt(512 + 2 * (wide ? 16 : 8) + (wide ? 8 : 4),0x7fffffff); rejected(invalid);
        }
        assert !ElfMemoryLayout.safeName("../libevil.so");
        assert !ElfMemoryLayout.safeName("libevil.so/other");
        assert !ElfMemoryLayout.safeName("libbad\u0000.so");
        assert ElfMemoryLayout.safeName("libstdc++_shared.so");
        if (args.length == 3) Files.write(Path.of(args[1]),
                ElfMemoryLayout.ensureSoname(Files.readAllBytes(Path.of(args[0])),args[2]));
        System.out.println("ELF 内存加载边界与 SONAME 检查通过");
    }
}
