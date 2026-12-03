package com.yqsh.protector.packer;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import com.android.tools.smali.dexlib2.builder.instruction.*;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction12x;
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction21c;
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction31c;
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction35c;
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction3rc;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.iface.reference.TypeReference;
import com.android.tools.smali.dexlib2.immutable.*;
import com.android.tools.smali.dexlib2.immutable.instruction.*;
import com.android.tools.smali.dexlib2.immutable.reference.*;
import com.android.tools.smali.dexlib2.rewriter.*;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import com.android.tools.smali.dexlib2.Opcodes;
import java.io.IOException;
import java.nio.file.*;
import java.util.*;

/** 在原业务类添加小型分派，不把未知库的 JNI 调用转交给壳加载器。 */
final class NativeCallsiteRewriter {
    static final String BRIDGE = "Ldev/mocika/shield/loader/MocikaNativeLibraries;";
    private static final String WRAPPER = "$shellsmith$load";
    private static final String WRAPPER_LIBRARY = "$shellsmith$loadLibrary";
    private static final String STRING = "Ljava/lang/String;";
    private static final String SYSTEM = "Ljava/lang/System;";
    /** 静态字符串只在最近若干条指令内作为加载参数证据，避免陈旧寄存器造成假覆盖。 */
    private static final int STRING_EVIDENCE_WINDOW = 4;
    private NativeCallsiteRewriter() {}

    /** 逐库覆盖证据与不可接管的动态入口；由 PackerMain 在归档保护时强制校验。 */
    static final class Coverage {
        final Set<String> directPaths = new TreeSet<>();
        final Set<String> directLibraries = new TreeSet<>();
        /** DEX 字符串中出现的库名；动态拼接路径无法把字符串直接关联到调用参数。 */
        final Set<String> referencedLibraries = new TreeSet<>();
        final Set<String> reflectiveLoads = new TreeSet<>();
        /** 含受保护 System.loadLibrary 引用的类；只在这些类内改写 loadLibrary 分派。 */
        final Set<String> classesWithProtectedLibrary = new TreeSet<>();
        int rewritten;
    }

    /** 兼容既有调用：只改写，不做归档逐库覆盖校验。 */
    static int rewrite(List<Path> files) throws IOException {
        return rewrite(files, Set.of(), Set.of()).rewritten;
    }

    /**
     * 改写直接 {@code System.load(String)}，并核对每个归档库都有可接管的直接入口。
     * <p>
     * 全局至少一次改写不能代表全部归档库；反射、方法句柄或无法静态确认路径的入口
     * 会在转换期失败关闭，而不是留到设备上抛 {@link UnsatisfiedLinkError}。
     */
    static Coverage rewrite(List<Path> files, Set<String> requiredLibraries) throws IOException {
        return rewrite(files, requiredLibraries, Set.of());
    }

    static Coverage rewrite(List<Path> files, Set<String> requiredLibraries,
                            Set<String> protectedLibraries) throws IOException {
        Coverage coverage = new Coverage();
        Set<String> required = normalizeLibraries(requiredLibraries);
        Set<String> protectedNames = new TreeSet<>();
        if (protectedLibraries != null) {
            for (String name : protectedLibraries) {
                String normalized = basename(name);
                if (normalized != null) protectedNames.add(normalized);
            }
        }
        for (Path file : files) {
            DexPool pool = new DexPool(Opcodes.getDefault());
            int[] changed = {0};
            int[] loads = {0};
            int[] libraries = {0};
            for (ClassDef cls : UiCallsiteRewriter.read(file).getClasses()) {
                if (BRIDGE.equals(cls.getType())) throw new IOException("原 DEX 占用了原生归档桥类");
                for (Method m : cls.getMethods()) {
                    if (WRAPPER.equals(m.getName()) || WRAPPER_LIBRARY.equals(m.getName())) {
                        throw new IOException("原 DEX 占用了原生加载分派方法");
                    }
                    if (m.getImplementation() != null) inspect(m, coverage, required, protectedNames);
                }
                int before = changed[0];
                MethodReference loadWrapper = new ImmutableMethodReference(cls.getType(), WRAPPER, List.of(STRING), "V");
                MethodReference libraryWrapper = new ImmutableMethodReference(cls.getType(), WRAPPER_LIBRARY, List.of(STRING), "V");
                boolean rewriteLibrary = coverage.classesWithProtectedLibrary.contains(cls.getType());
                var rewritten = ImmutableClassDef.of(new DexRewriter(new RewriterModule() {
                    @Override public Rewriter<Instruction> getInstructionRewriter(Rewriters rewriters) {
                        return instruction -> redirect(instruction, loadWrapper, libraryWrapper,
                                changed, loads, libraries, rewriteLibrary);
                    }
                }).getClassDefRewriter().rewrite(cls));
                if (changed[0] == before) { pool.internClass(cls); continue; }
                // ponytail: API 21 的接口不支持此静态分派；明确拒绝，后续需要时再做伴生类改写。
                if (AccessFlags.INTERFACE.isSet(cls.getAccessFlags())) {
                    throw new IOException("暂不支持接口中的 System.load/System.loadLibrary 归档改写");
                }
                List<Method> methods = new ArrayList<>();
                rewritten.getMethods().forEach(methods::add);
                if (loads[0] > 0) methods.add(loadWrapper(cls));
                if (libraries[0] > 0) methods.add(libraryWrapper(cls));
                pool.internClass(new ImmutableClassDef(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(),
                        cls.getInterfaces(), cls.getSourceFile(), cls.getAnnotations(), cls.getFields(), methods));
            }
            if (changed[0] == 0) continue;
            Path temp = Files.createTempFile(file.getParent(), "native-calls-", ".dex");
            try {
                FileDataStore output = new FileDataStore(temp.toFile());
                try { pool.writeTo(output); } finally { output.close(); }
                Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
            } finally { Files.deleteIfExists(temp); }
            coverage.rewritten += changed[0];
        }
        if (!required.isEmpty()) verifyCoverage(coverage, required);
        return coverage;
    }

    private static Set<String> normalizeLibraries(Set<String> libraries) {
        Set<String> normalized = new TreeSet<>();
        if (libraries == null) return normalized;
        for (String library : libraries) {
            String basename = basename(library);
            if (basename == null) throw new IllegalArgumentException("归档库名无效：" + library);
            normalized.add(basename);
        }
        return normalized;
    }

    private static void verifyCoverage(Coverage coverage, Set<String> required) throws IOException {
        if (!coverage.reflectiveLoads.isEmpty()) {
            throw new IOException("原生归档库存在反射或方法句柄加载入口，转换无法接管："
                    + String.join(", ", coverage.reflectiveLoads)
                    + "；请改用 System.load(String) 或 System.loadLibrary(String)，或关闭归档保护");
        }
        if (coverage.rewritten == 0 && coverage.directLibraries.isEmpty()) {
            throw new IOException("原生归档未找到可接管的 System.load/System.loadLibrary 入口，拒绝无效保护");
        }
        List<String> missing = new ArrayList<>();
        for (String library : required) {
            boolean covered = coverage.directPaths.contains(library)
                    || coverage.directLibraries.contains(loadLibraryName(library))
                    || coverage.referencedLibraries.contains(library);
            if (!covered) missing.add(library);
        }
        if (!missing.isEmpty()) {
            throw new IOException("无法确认以下原生归档库的加载入口或库名引用："
                    + String.join(", ", missing)
                    + "；不能用一个无关的 System.load 调用代表全部归档库");
        }
    }

    private static void inspect(Method method, Coverage coverage, Set<String> required,
                                Set<String> protectedLibraries) {
        Map<Integer, TimedString> strings = new HashMap<>();
        boolean loadText = false;
        boolean systemSignal = false;
        boolean reflectionCall = false;
        int index = 0;
        for (Instruction instruction : method.getImplementation().getInstructions()) {
            if (instruction instanceof Instruction21c constant
                    && constant.getOpcode() == Opcode.CONST_STRING
                    && constant.getReference() instanceof StringReference reference) {
                strings.put(constant.getRegisterA(), new TimedString(reference.getString(), index));
                collectReferencedLibraries(reference.getString(), coverage);
                collectRequiredNameReferences(reference.getString(), required, coverage);
                loadText |= "load".equals(reference.getString());
                systemSignal |= "java.lang.System".equals(reference.getString());
            } else if (instruction instanceof Instruction31c constant
                    && constant.getOpcode() == Opcode.CONST_STRING_JUMBO
                    && constant.getReference() instanceof StringReference reference) {
                strings.put(constant.getRegisterA(), new TimedString(reference.getString(), index));
                collectReferencedLibraries(reference.getString(), coverage);
                collectRequiredNameReferences(reference.getString(), required, coverage);
                loadText |= "load".equals(reference.getString());
                systemSignal |= "java.lang.System".equals(reference.getString());
            } else if (instruction instanceof Instruction21c constant
                    && constant.getOpcode() == Opcode.CONST_CLASS
                    && constant.getReference() instanceof TypeReference reference) {
                systemSignal |= SYSTEM.equals(reference.getType());
            } else if (instruction instanceof Instruction12x move
                    && move.getOpcode() == Opcode.MOVE_OBJECT) {
                TimedString value = strings.get(move.getRegisterB());
                if (value != null) strings.put(move.getRegisterA(), value);
            } else if (instruction instanceof ReferenceInstruction reference
                    && reference.getReference() instanceof MethodReference target) {
                int argument = stringArgumentRegister(instruction, target);
                if (argument >= 0) {
                    TimedString value = strings.get(argument);
                    if (value != null && index - value.index <= STRING_EVIDENCE_WINDOW) {
                        String text = value.value;
                        if (SYSTEM.equals(target.getDefiningClass()) && "load".equals(target.getName())) {
                            String basename = basename(text);
                            if (basename != null) coverage.directPaths.add(basename);
                        } else if (SYSTEM.equals(target.getDefiningClass())
                                && "loadLibrary".equals(target.getName())
                                && text.matches("[A-Za-z0-9_.+\\-]+")) {
                            coverage.directLibraries.add(text);
                            String filename = "lib" + text + ".so";
                            coverage.referencedLibraries.add(filename);
                            if (protectedLibraries.contains(filename)) {
                                coverage.classesWithProtectedLibrary.add(method.getDefiningClass());
                            }
                        }
                    }
                }
                if ("Ljava/lang/Class;".equals(target.getDefiningClass())
                        && Set.of("getMethod", "getDeclaredMethod", "getMethods")
                                .contains(target.getName())) {
                    reflectionCall = true;
                } else if ("Ljava/lang/reflect/Method;".equals(target.getDefiningClass())
                        && "invoke".equals(target.getName())) {
                    reflectionCall = true;
                } else if ("Ljava/lang/invoke/MethodHandles$Lookup;".equals(target.getDefiningClass())
                        && Set.of("findStatic", "findVirtual", "unreflect").contains(target.getName())) {
                    reflectionCall = true;
                }
            }
            index++;
        }
        if (loadText && systemSignal && reflectionCall) {
            coverage.reflectiveLoads.add(method.getDefiningClass() + "->" + method.getName());
        }
    }

    /** 返回 {@code System.load/loadLibrary(String)} 的参数字符串寄存器；不是该调用时返回 -1。 */
    private static int stringArgumentRegister(Instruction instruction, MethodReference target) {
        if (!SYSTEM.equals(target.getDefiningClass()) || !target.getReturnType().equals("V")
                || !target.getParameterTypes().equals(List.of(STRING))) return -1;
        boolean load = "load".equals(target.getName());
        boolean loadLibrary = "loadLibrary".equals(target.getName());
        if (!load && !loadLibrary) return -1;
        if (instruction instanceof Instruction35c call) return call.getRegisterC();
        if (instruction instanceof Instruction3rc call) return call.getStartRegister();
        return -1;
    }

    /** 归档加载器可能按运行期拼接名字；DEX 中出现的去掉 lib/.so 的库名同样算引用证据。 */
    private static void collectRequiredNameReferences(String text, Set<String> required,
                                                      Coverage coverage) {
        if (text == null || required == null || required.isEmpty()) return;
        String lower = text.toLowerCase(java.util.Locale.ROOT);
        for (String library : required) {
            String plain = loadLibraryName(library).toLowerCase(java.util.Locale.ROOT);
            if (lower.equals(plain) || (plain.length() >= 8 && lower.contains(plain))) {
                coverage.referencedLibraries.add(library);
            }
        }
    }

    private static void collectReferencedLibraries(String text, Coverage coverage) {
        if (text == null) return;
        int index = 0;
        while (index < text.length()) {
            int start = text.indexOf("lib", index);
            if (start < 0) return;
            if (start > 0 && isLibraryNameChar(text.charAt(start - 1))) {
                index = start + 3;
                continue;
            }
            int end = start + 3;
            while (end < text.length() && isLibraryNameChar(text.charAt(end))) end++;
            String candidate = text.substring(start, end);
            if (candidate.matches("lib[A-Za-z0-9_.+\\-]+\\.so")) {
                coverage.referencedLibraries.add(candidate);
            }
            index = Math.max(end, start + 3);
        }
    }

    private static boolean isLibraryNameChar(char value) {
        return Character.isLetterOrDigit(value)
                || value == '_' || value == '.' || value == '+' || value == '-';
    }

    private static String basename(String path) {
        if (path == null) return null;
        int slash = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
        String name = slash >= 0 ? path.substring(slash + 1) : path;
        return name.matches("lib[A-Za-z0-9_.+\\-]+\\.so") ? name : null;
    }

    private static String loadLibraryName(String basename) {
        return basename.substring(3, basename.length() - 3);
    }

    private static final class TimedString {
        final String value;
        final int index;

        TimedString(String value, int index) {
            this.value = value;
            this.index = index;
        }
    }

    private static Instruction redirect(Instruction i, MethodReference loadWrapper,
                                        MethodReference libraryWrapper, int[] count,
                                        int[] loads, int[] libraries,
                                        boolean rewriteLibrary) {
        if (i.getOpcode() != Opcode.INVOKE_STATIC && i.getOpcode() != Opcode.INVOKE_STATIC_RANGE) return i;
        MethodReference m;
        if (i instanceof Instruction35c v && v.getReference() instanceof MethodReference ref) m = ref;
        else if (i instanceof Instruction3rc v && v.getReference() instanceof MethodReference ref) m = ref;
        else return i;
        if (!SYSTEM.equals(m.getDefiningClass()) || !m.getReturnType().equals("V")
                || !m.getParameterTypes().equals(List.of(STRING))) return i;
        MethodReference wrapper;
        if ("load".equals(m.getName())) {
            wrapper = loadWrapper;
            loads[0]++;
        } else if ("loadLibrary".equals(m.getName())) {
            if (!rewriteLibrary) return i;
            wrapper = libraryWrapper;
            libraries[0]++;
        } else {
            return i;
        }
        count[0]++;
        if (i instanceof Instruction35c v) return new ImmutableInstruction35c(Opcode.INVOKE_STATIC,
                v.getRegisterCount(), v.getRegisterC(), v.getRegisterD(), v.getRegisterE(), v.getRegisterF(), v.getRegisterG(), wrapper);
        Instruction3rc v = (Instruction3rc) i;
        return new ImmutableInstruction3rc(Opcode.INVOKE_STATIC_RANGE, v.getStartRegister(), v.getRegisterCount(), wrapper);
    }

    private static Method loadWrapper(ClassDef cls) {
        MethodImplementationBuilder code = new MethodImplementationBuilder(4);
        code.addInstruction(new BuilderInstruction21c(Opcode.CONST_CLASS, 0, new ImmutableTypeReference(cls.getType())));
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Class;", "getClassLoader", List.of(), "Ljava/lang/ClassLoader;")));
        code.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 3, 0, 0, 0,
                new ImmutableMethodReference(BRIDGE, "archiveLibrary", List.of("Ljava/lang/ClassLoader;", STRING), STRING)));
        code.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1));
        var original = code.getLabel("original");
        code.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 1, original));
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0,
                new ImmutableMethodReference(BRIDGE, "libraryPath", List.of("Ljava/lang/ClassLoader;", STRING), STRING)));
        code.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2));
        var loadLibrary = code.getLabel("loadLibrary");
        // 磁盘路径允许返回 null；独立保留归档库名，内存分支不能把 null 交给 loadLibrary。
        code.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 2, loadLibrary));
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/System;", "load", List.of(STRING), "V")));
        code.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        code.addLabel("loadLibrary");
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/System;", "loadLibrary", List.of(STRING), "V")));
        code.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        code.addLabel("original");
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 3, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/System;", "load", List.of(STRING), "V")));
        code.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        return new ImmutableMethod(cls.getType(), WRAPPER,
                List.of(new ImmutableMethodParameter(STRING, Set.of(), null)), "V",
                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.SYNTHETIC.getValue(), Set.of(), Set.of(), code.getMethodImplementation());
    }

    private static Method libraryWrapper(ClassDef cls) {
        MethodImplementationBuilder code = new MethodImplementationBuilder(2);
        code.addInstruction(new BuilderInstruction21c(Opcode.CONST_CLASS, 0, new ImmutableTypeReference(cls.getType())));
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Class;", "getClassLoader", List.of(), "Ljava/lang/ClassLoader;")));
        code.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0,
                new ImmutableMethodReference(BRIDGE, "libraryPath", List.of("Ljava/lang/ClassLoader;", STRING), STRING)));
        code.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        var fallback = code.getLabel("fallback");
        code.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 0, fallback));
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/System;", "load", List.of(STRING), "V")));
        code.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        code.addLabel("fallback");
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/System;", "loadLibrary", List.of(STRING), "V")));
        code.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        return new ImmutableMethod(cls.getType(), WRAPPER_LIBRARY,
                List.of(new ImmutableMethodParameter(STRING, Set.of(), null)), "V",
                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.SYNTHETIC.getValue(), Set.of(), Set.of(), code.getMethodImplementation());
    }
}
