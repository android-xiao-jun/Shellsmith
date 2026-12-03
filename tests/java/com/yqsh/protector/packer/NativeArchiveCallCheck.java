package com.yqsh.protector.packer;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.immutable.*;
import com.android.tools.smali.dexlib2.immutable.instruction.*;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableTypeReference;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import java.util.Set;
import java.nio.file.*;
import java.util.List;

/** 自检及设备载荷共用实际改写入口。 */
public class NativeArchiveCallCheck {
    private static final String OWNER = "Lfixture/Caller;";
    private static final String DISPATCH = OWNER + "->$shellsmith$load(Ljava/lang/String;)V";

    public static void main(String[] args) throws Exception {
        if (args.length == 1) {
            if (NativeCallsiteRewriter.rewrite(List.of(Path.of(args[0]))) == 0) {
                throw new AssertionError("未改写调用");
            }
            return;
        }
        Path work = Files.createTempDirectory("native-call-check-");
        try {
            checkDirectAndRanged(work);
            checkPerLibraryCoverage(work);
            checkReflectiveEntryFailsClosed(work);
            checkInterfaceRejected(work);
            System.out.println("原生归档调用改写及逐库覆盖检查通过");
        } finally {
            try (var files = Files.walk(work)) {
                for (Path p : files.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(p);
            }
        }
    }

    private static void checkDirectAndRanged(Path work) throws Exception {
        Path dex = writeDex(work.resolve("basic"), "classes.dex",
                List.of(normalMethod(), rangedMethod()));
        Path missing = writeDex(work.resolve("missing"), "classes.dex",
                List.of(normalMethod(), rangedMethod()));
        NativeCallsiteRewriter.Coverage coverage =
                NativeCallsiteRewriter.rewrite(List.of(dex), Set.of());
        if (coverage.rewritten != 2) throw new AssertionError("改写数量无效");
        int wrappers = 0, calls = 0, ranges = 0;
        for (var cls : UiCallsiteRewriter.read(dex).getClasses()) for (var m : cls.getMethods()) {
            boolean wrapper = m.getName().equals("$shellsmith$load");
            if (wrapper) {
                wrappers++;
                if (!m.getDefiningClass().equals(OWNER) || m.getImplementation().getRegisterCount() != 4) {
                    throw new AssertionError("调用者归属或寄存器变化 registers=" + m.getImplementation().getRegisterCount());
                }
            }
            for (var i : m.getImplementation().getInstructions()) if (i instanceof ReferenceInstruction ref
                    && ref.getReference() instanceof MethodReference target) {
                if (!wrapper && target.getDefiningClass().equals("Ljava/lang/System;")) {
                    throw new AssertionError("遗漏原调用");
                }
                if (target.getName().equals("$shellsmith$load")) {
                    calls++;
                    if (i.getOpcode() == Opcode.INVOKE_STATIC_RANGE) ranges++;
                }
            }
        }
        if (wrappers != 1 || calls != 2 || ranges != 1) throw new AssertionError("分派或 range 指令变化");
        try {
            NativeCallsiteRewriter.rewrite(List.of(missing), Set.of("libmissing.so"));
            throw new AssertionError("接受无覆盖的归档库清单");
        } catch (java.io.IOException expected) {
            if (!expected.getMessage().contains("libmissing.so")) throw expected;
        }
        try {
            NativeCallsiteRewriter.rewrite(List.of(dex), Set.of());
            throw new AssertionError("接受重复改写");
        } catch (java.io.IOException expected) {
            if (!expected.getMessage().contains("分派方法")) throw expected;
        }
    }

    private static void checkPerLibraryCoverage(Path work) throws Exception {
        Path direct = writeDex(work.resolve("direct"), "classes.dex", List.of(directMethod("libdirect.so")));
        NativeCallsiteRewriter.Coverage coverage =
                NativeCallsiteRewriter.rewrite(List.of(direct), Set.of("libdirect.so"));
        if (coverage.rewritten != 1 || !coverage.directPaths.contains("libdirect.so")) {
            throw new AssertionError("直接 System.load 覆盖证据缺失");
        }
        Path library = writeDex(work.resolve("library"), "classes.dex", List.of(loadLibraryMethod("direct")));
        coverage = NativeCallsiteRewriter.rewrite(List.of(library), Set.of(),
                Set.of("libdirect.so"));
        if (coverage.rewritten != 1 || !coverage.directLibraries.contains("direct")) {
            throw new AssertionError("System.loadLibrary 覆盖证据缺失");
        }
        // 动态拼接路径无法把字符串直接关联到参数；同 DEX 的库名引用加可接管入口是保守证据。
        Path dynamic = writeDex(work.resolve("dynamic"), "classes.dex",
                List.of(dynamicMethod(), nameMethod("libdynamic.so")));
        coverage = NativeCallsiteRewriter.rewrite(List.of(dynamic), Set.of("libdynamic.so"));
        if (coverage.rewritten != 1 || !coverage.referencedLibraries.contains("libdynamic.so")) {
            throw new AssertionError("动态路径的库名引用证据缺失");
        }
    }

    private static void checkReflectiveEntryFailsClosed(Path work) throws Exception {
        Path dex = writeDex(work.resolve("reflective"), "classes.dex",
                List.of(directMethod("libdirect.so"), reflectiveMethod()));
        try {
            NativeCallsiteRewriter.rewrite(List.of(dex), Set.of("libdirect.so"));
            throw new AssertionError("接受反射归档入口");
        } catch (java.io.IOException expected) {
            if (!expected.getMessage().contains("反射")) throw expected;
        }
    }

    private static void checkInterfaceRejected(Path work) throws Exception {
        Path dex = writeDex(work.resolve("interface"), "classes.dex",
                List.of(normalMethod()), 0x601);
        byte[] before = Files.readAllBytes(dex);
        try {
            NativeCallsiteRewriter.rewrite(List.of(dex));
            throw new AssertionError("接受接口静态分派");
        } catch (java.io.IOException expected) {
            // 预期失败关闭。
        }
        if (!java.util.Arrays.equals(before, Files.readAllBytes(dex))) {
            throw new AssertionError("拒绝后修改了 DEX");
        }
    }

    private static Path writeDex(Path directory, String name, List<ImmutableMethod> methods)
            throws Exception {
        return writeDex(directory, name, methods, 1);
    }

    private static Path writeDex(Path directory, String name, List<ImmutableMethod> methods, int flags)
            throws Exception {
        Files.createDirectories(directory);
        Path dex = directory.resolve(name);
        DexPool pool = new DexPool(Opcodes.getDefault());
        pool.internClass(new ImmutableClassDef(OWNER, flags, "Ljava/lang/Object;", List.of(), null,
                Set.of(), List.of(), methods));
        FileDataStore output = new FileDataStore(dex.toFile());
        try {
            pool.writeTo(output);
        } finally {
            output.close();
        }
        return dex;
    }

    private static ImmutableMethod normalMethod() {
        var load = new ImmutableMethodReference("Ljava/lang/System;", "load",
                List.of("Ljava/lang/String;"), "V");
        return new ImmutableMethod(OWNER, "normal",
                List.of(new ImmutableMethodParameter("Ljava/lang/String;", Set.of(), null)), "V",
                9, Set.of(), Set.of(),
                new ImmutableMethodImplementation(1, List.of(
                        new ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, load),
                        new ImmutableInstruction10x(Opcode.RETURN_VOID)), List.of(), List.of()));
    }

    private static ImmutableMethod rangedMethod() {
        var load = new ImmutableMethodReference("Ljava/lang/System;", "load",
                List.of("Ljava/lang/String;"), "V");
        return new ImmutableMethod(OWNER, "ranged",
                List.of(new ImmutableMethodParameter("Ljava/lang/String;", Set.of(), null)), "V",
                9, Set.of(), Set.of(),
                new ImmutableMethodImplementation(20, List.of(
                        new ImmutableInstruction3rc(Opcode.INVOKE_STATIC_RANGE, 19, 1, load),
                        new ImmutableInstruction10x(Opcode.RETURN_VOID)), List.of(), List.of()));
    }

    private static ImmutableMethod directMethod(String path) {
        var load = new ImmutableMethodReference("Ljava/lang/System;", "load",
                List.of("Ljava/lang/String;"), "V");
        return new ImmutableMethod(OWNER, "direct",
                List.of(), "V", 9, Set.of(), Set.of(),
                new ImmutableMethodImplementation(1, List.of(
                        new ImmutableInstruction21c(Opcode.CONST_STRING, 0,
                                new ImmutableStringReference("/data/user/0/app/files/" + path)),
                        new ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, load),
                        new ImmutableInstruction10x(Opcode.RETURN_VOID)), List.of(), List.of()));
    }

    private static ImmutableMethod loadLibraryMethod(String name) {
        var load = new ImmutableMethodReference("Ljava/lang/System;", "loadLibrary",
                List.of("Ljava/lang/String;"), "V");
        return new ImmutableMethod(OWNER, "directLibrary",
                List.of(), "V", 9, Set.of(), Set.of(),
                new ImmutableMethodImplementation(1, List.of(
                        new ImmutableInstruction21c(Opcode.CONST_STRING, 0,
                                new ImmutableStringReference(name)),
                        new ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, load),
                        new ImmutableInstruction10x(Opcode.RETURN_VOID)), List.of(), List.of()));
    }

    private static ImmutableMethod dynamicMethod() {
        var load = new ImmutableMethodReference("Ljava/lang/System;", "load",
                List.of("Ljava/lang/String;"), "V");
        return new ImmutableMethod(OWNER, "dynamic",
                List.of(new ImmutableMethodParameter("Ljava/lang/String;", Set.of(), null)), "V",
                9, Set.of(), Set.of(),
                new ImmutableMethodImplementation(1, List.of(
                        new ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, load),
                        new ImmutableInstruction10x(Opcode.RETURN_VOID)), List.of(), List.of()));
    }

    private static ImmutableMethod nameMethod(String name) {
        return new ImmutableMethod(OWNER, "name", List.of(), "Ljava/lang/String;",
                9, Set.of(), Set.of(),
                new ImmutableMethodImplementation(1, List.of(
                        new ImmutableInstruction21c(Opcode.CONST_STRING, 0,
                                new ImmutableStringReference(name)),
                        new ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)), List.of(), List.of()));
    }

    private static ImmutableMethod reflectiveMethod() {
        var getMethod = new ImmutableMethodReference("Ljava/lang/Class;", "getMethod",
                List.of("Ljava/lang/String;", "[Ljava/lang/Class;"), "Ljava/lang/reflect/Method;");
        return new ImmutableMethod(OWNER, "reflective",
                List.of(), "V", 9, Set.of(), Set.of(),
                new ImmutableMethodImplementation(3, List.of(
                        new ImmutableInstruction21c(Opcode.CONST_CLASS, 0,
                                new ImmutableTypeReference("Ljava/lang/System;")),
                        new ImmutableInstruction21c(Opcode.CONST_STRING, 1,
                                new ImmutableStringReference("load")),
                        new ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                        new ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 1, 2, 0, 0, getMethod),
                        new ImmutableInstruction10x(Opcode.RETURN_VOID)), List.of(), List.of()));
    }

    private NativeArchiveCallCheck() {}
}
