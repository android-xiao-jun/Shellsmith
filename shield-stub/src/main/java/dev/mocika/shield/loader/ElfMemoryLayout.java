package dev.mocika.shield.loader;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;

/** 构建端与运行时共用的受限 ELF 动态表解析；不执行映射、重定位或符号解析。 */
public final class ElfMemoryLayout {
    private static final int MAX_BYTES = 32 * 1024 * 1024;
    private final byte[] bytes;
    private final ByteBuffer data;
    private final boolean wide;
    private final int phoff, phsize, phnum, shoff, shsize, shnum;
    private final int dynamic, dynamicSize, stringOffset, stringSize;
    private final long stringAddress;
    private final List<Integer> entries = new ArrayList<>();

    public static final class Info {
        public final String soname;
        public final String[] dependencies;
        private Info(String soname, String[] dependencies) {
            this.soname = soname;
            this.dependencies = dependencies;
        }
    }

    public static Info inspect(byte[] bytes) {
        return new ElfMemoryLayout(bytes).info();
    }

    private ElfMemoryLayout(byte[] bytes) {
        if (bytes == null || bytes.length < 52 || bytes.length > MAX_BYTES
                || bytes[0] != 0x7f || bytes[1] != 'E' || bytes[2] != 'L'
                || bytes[3] != 'F' || (bytes[4] != 1 && bytes[4] != 2)
                || bytes[5] != 1 || bytes[6] != 1) throw invalid();
        this.bytes = bytes;
        data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        wide = bytes[4] == 2;
        range(0, wide ? 64 : 52);
        if (data.getShort(16) != 3) throw invalid();
        phoff = offset(word(wide ? 32 : 28));
        phsize = ushort(wide ? 54 : 42);
        phnum = ushort(wide ? 56 : 44);
        shoff = offset(word(wide ? 40 : 32));
        shsize = ushort(wide ? 58 : 46);
        shnum = ushort(wide ? 60 : 48);
        if (phsize != (wide ? 56 : 32) || phnum < 1 || phnum > 4096) throw invalid();
        range(phoff, (long) phsize * phnum);
        if (shnum > 0) {
            if (shsize != (wide ? 64 : 40)) throw invalid();
            range(shoff, (long) shsize * shnum);
        }
        int found = -1, length = 0;
        for (int index = 0; index < phnum; index++) {
            int p = phoff + index * phsize;
            if (data.getInt(p) == 2) {
                if (found >= 0) throw invalid();
                found = offset(word(p + (wide ? 8 : 4)));
                length = offset(word(p + (wide ? 32 : 16)));
                range(found, length);
            }
        }
        if (found < 0 || length == 0 || length % (wide ? 16 : 8) != 0) throw invalid();
        dynamic = found;
        dynamicSize = length;
        boolean terminated = false;
        long strings = -1, size = -1;
        for (int p = dynamic; p < dynamic + dynamicSize; p += wide ? 16 : 8) {
            long tag = word(p);
            if (tag == 0) { terminated = true; break; }
            entries.add(p);
            if (tag == 5) { if (strings >= 0) throw invalid(); strings = word(p + valueOffset()); }
            if (tag == 10) { if (size >= 0) throw invalid(); size = word(p + valueOffset()); }
        }
        if (!terminated || strings < 0 || size < 1 || size > MAX_BYTES) throw invalid();
        stringAddress = strings;
        stringSize = (int) size;
        stringOffset = virtualOffset(strings, size);
    }

    private Info info() {
        String soname = null;
        LinkedHashSet<String> dependencies = new LinkedHashSet<>();
        for (int p : entries) {
            long tag = word(p);
            if (tag == 14) {
                if (soname != null) throw invalid();
                soname = string(word(p + valueOffset()));
            } else if (tag == 1) {
                if (dependencies.size() >= 256) throw invalid();
                dependencies.add(string(word(p + valueOffset())));
            }
        }
        return new Info(soname, dependencies.toArray(new String[0]));
    }

    /** 仅为显式内存候选补齐缺失 SONAME；原指令、重定位和已存在的库名保持不变。 */
    public static byte[] ensureSoname(byte[] input, String name) {
        if (!safeName(name)) throw invalid();
        ElfMemoryLayout elf = new ElfMemoryLayout(input);
        Info info = elf.info();
        if (info.soname != null) {
            if (!name.equals(info.soname)) throw invalid();
            return input;
        }
        int slot = -1, strtab = -1, strsz = -1;
        for (int p : elf.entries) {
            long tag = elf.word(p);
            if (tag == 5) strtab = p;
            if (tag == 10) strsz = p;
            // Bionic 忽略这两个重定位计数提示；不删除或改写真实重定位表。
            if (tag == 0x6ffffff9L || tag == 0x6ffffffaL) slot = p;
        }
        int sentinel = elf.dynamic + elf.entries.size() * (elf.wide ? 16 : 8);
        if (slot < 0 && sentinel + 2 * (elf.wide ? 16 : 8) <= elf.dynamic + elf.dynamicSize) {
            slot = sentinel;
        }
        if (slot < 0 || strtab < 0 || strsz < 0) throw invalid();
        long alignment = 16384, endAddress = 0;
        int phdr = -1;
        for (int index = 0; index < elf.phnum; index++) {
            int p = elf.phoff + index * elf.phsize;
            if (elf.data.getInt(p) == 6) {
                if (phdr >= 0) throw invalid();
                phdr = index;
            }
            if (elf.data.getInt(p) != 1) continue;
            long start = elf.word(p + (elf.wide ? 16 : 8));
            long size = elf.word(p + (elf.wide ? 40 : 20));
            if (start > Long.MAX_VALUE - size) throw invalid();
            endAddress = Math.max(endAddress, start + size);
            long align = elf.word(p + (elf.wide ? 48 : 28));
            if (align > 0 && (align & (align - 1)) != 0) throw invalid();
            alignment = Math.max(alignment, align);
        }
        if (alignment > 65536) throw invalid();
        int count = elf.phnum + (phdr < 0 ? 2 : 1);
        if (count > 4096) throw invalid();
        long segmentOffset = align(input.length, alignment);
        long segmentAddress = align(endAddress, alignment);
        long tableBytes = (long) count * elf.phsize;
        long stringDelta = align(tableBytes, 16);
        byte[] encodedName = (name + '\0').getBytes(StandardCharsets.US_ASCII);
        long segmentBytes = stringDelta + elf.stringSize + encodedName.length;
        if (segmentOffset + segmentBytes > MAX_BYTES || (!elf.wide
                && segmentAddress + segmentBytes > 0xffffffffL)) throw invalid();
        byte[] output = Arrays.copyOf(input, (int) (segmentOffset + segmentBytes));
        ByteBuffer out = ByteBuffer.wrap(output).order(ByteOrder.LITTLE_ENDIAN);
        System.arraycopy(input, elf.phoff, output,
                (int) segmentOffset + (phdr < 0 ? elf.phsize : 0), elf.phnum * elf.phsize);
        int descriptorIndex = phdr < 0 ? 0 : phdr;
        elf.program(out, (int) segmentOffset + descriptorIndex * elf.phsize, 6,
                segmentOffset, segmentAddress, tableBytes, 8);
        elf.program(out, (int) segmentOffset + (count - 1) * elf.phsize, 1,
                segmentOffset, segmentAddress, segmentBytes, alignment);
        elf.putWord(out, elf.wide ? 32 : 28, segmentOffset);
        out.putShort(elf.wide ? 56 : 44, (short) count);
        int newStrings = (int) (segmentOffset + stringDelta);
        long newStringAddress = segmentAddress + stringDelta;
        System.arraycopy(input, elf.stringOffset, output, newStrings, elf.stringSize);
        System.arraycopy(encodedName, 0, output, newStrings + elf.stringSize, encodedName.length);
        elf.putWord(out, strtab + elf.valueOffset(), newStringAddress);
        elf.putWord(out, strsz + elf.valueOffset(), elf.stringSize + encodedName.length);
        elf.putWord(out, slot, 14);
        elf.putWord(out, slot + elf.valueOffset(), elf.stringSize);
        for (int index = 0; index < elf.shnum; index++) {
            int p = elf.shoff + index * elf.shsize;
            if (elf.data.getInt(p + 4) == 3
                    && elf.word(p + (elf.wide ? 16 : 12)) == elf.stringAddress
                    && elf.word(p + (elf.wide ? 24 : 16)) == elf.stringOffset) {
                elf.putWord(out, p + (elf.wide ? 16 : 12), newStringAddress);
                elf.putWord(out, p + (elf.wide ? 24 : 16), newStrings);
                elf.putWord(out, p + (elf.wide ? 32 : 20), elf.stringSize + encodedName.length);
            }
        }
        Info normalized = inspect(output);
        if (!name.equals(normalized.soname) || !Arrays.equals(info.dependencies, normalized.dependencies)) {
            throw invalid();
        }
        return output;
    }

    private void program(ByteBuffer out, int p, int type, long offset, long address,
            long size, long alignment) {
        out.putInt(p, type);
        if (wide) out.putInt(p + 4, 4);
        putWord(out, p + (wide ? 8 : 4), offset);
        putWord(out, p + (wide ? 16 : 8), address);
        putWord(out, p + (wide ? 24 : 12), address);
        putWord(out, p + (wide ? 32 : 16), size);
        putWord(out, p + (wide ? 40 : 20), size);
        if (!wide) out.putInt(p + 24, 4);
        putWord(out, p + (wide ? 48 : 28), alignment);
    }

    private String string(long index) {
        if (index < 0 || index >= stringSize) throw invalid();
        int start = stringOffset + (int) index, end = start;
        while (end < stringOffset + stringSize && end - start <= 255 && bytes[end] != 0) end++;
        if (end >= stringOffset + stringSize || end == start || end - start > 255) throw invalid();
        String value = new String(bytes, start, end - start, StandardCharsets.US_ASCII);
        if (!safeName(value)) throw invalid();
        return value;
    }

    public static boolean safeName(String name) {
        return name != null && name.length() <= 255 && name.matches("lib[A-Za-z0-9_.+\\-]+\\.so");
    }

    private int virtualOffset(long address, long size) {
        for (int index = 0; index < phnum; index++) {
            int p = phoff + index * phsize;
            if (data.getInt(p) != 1) continue;
            long virtual = word(p + (wide ? 16 : 8));
            long fileSize = word(p + (wide ? 32 : 16));
            if (address >= virtual && address - virtual <= fileSize
                    && size <= fileSize - (address - virtual)) {
                long off = word(p + (wide ? 8 : 4)) + (address - virtual);
                range(off, size);
                return (int) off;
            }
        }
        throw invalid();
    }

    private long word(int offset) {
        range(offset, wide ? 8 : 4);
        long value = wide ? data.getLong(offset) : data.getInt(offset) & 0xffffffffL;
        if (value < 0) throw invalid();
        return value;
    }

    private void putWord(ByteBuffer out, int offset, long value) {
        if (value < 0 || (!wide && value > 0xffffffffL)) throw invalid();
        if (wide) out.putLong(offset, value); else out.putInt(offset, (int) value);
    }

    private int valueOffset() { return wide ? 8 : 4; }
    private int ushort(int offset) { return data.getShort(offset) & 0xffff; }
    private int offset(long value) { range(value, 0); return (int) value; }
    private void range(long offset, long size) {
        if (offset < 0 || size < 0 || size > bytes.length || offset > bytes.length - size) throw invalid();
    }
    private static long align(long value, long alignment) {
        if (value < 0 || value > Long.MAX_VALUE - alignment + 1) throw invalid();
        return (value + alignment - 1) & -alignment;
    }
    private static IllegalArgumentException invalid() { return new IllegalArgumentException("N87"); }
}
