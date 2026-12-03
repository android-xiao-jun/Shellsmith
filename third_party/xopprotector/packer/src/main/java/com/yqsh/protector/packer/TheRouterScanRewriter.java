package com.yqsh.protector.packer;

import com.android.tools.smali.dexlib2.*;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import com.android.tools.smali.dexlib2.builder.instruction.*;
import com.android.tools.smali.dexlib2.iface.*;
import com.android.tools.smali.dexlib2.iface.instruction.*;
import com.android.tools.smali.dexlib2.iface.instruction.formats.*;
import com.android.tools.smali.dexlib2.iface.reference.*;
import com.android.tools.smali.dexlib2.immutable.*;
import com.android.tools.smali.dexlib2.immutable.instruction.*;
import com.android.tools.smali.dexlib2.immutable.reference.*;
import com.android.tools.smali.dexlib2.rewriter.*;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import java.io.IOException;
import java.nio.file.*;
import java.util.*;

/** 为 R8 已内联 getter 的 TheRouter 保留原扫描和注册逻辑，只替换类名枚举来源。 */
final class TheRouterScanRewriter {
    private static final String BRIDGE = "Ldev/mocika/shield/compat/TheRouterEntries;";
    private static final String DEX = "Ldalvik/system/DexFile;";
    private static final String ENUM = "Ljava/util/Enumeration;";
    private static final Set<String> PREFIXES = Set.of(
            "a.ServiceProvider__TheRouter__", "a.RouterMap__TheRouter__", "__TheRouter__Autowired");
    private static final MethodReference ENTRY = new ImmutableMethodReference(
            BRIDGE, "entries", List.of("Ljava/lang/Object;"), ENUM);

    static int rewrite(Path directory) throws IOException {
        List<Path> files;
        try (var paths = Files.list(directory)) {
            files = paths.filter(p -> p.getFileName().toString().endsWith(".dex")).sorted().toList();
        }
        Set<String> names = new TreeSet<>();
        Map<Path, Set<String>> scans = new LinkedHashMap<>();
        for (Path file : files) {
            Set<String> methods = new HashSet<>();
            for (ClassDef cls : UiCallsiteRewriter.read(file).getClasses()) {
                if (BRIDGE.equals(cls.getType())) throw new IOException("原 DEX 占用了 TheRouter 扫描桥类");
                String name = cls.getType().substring(1, cls.getType().length() - 1).replace('/', '.');
                if (!name.contains("$") && (name.startsWith("a.ServiceProvider__TheRouter__")
                        || name.startsWith("a.RouterMap__TheRouter__") || name.endsWith("__TheRouter__Autowired"))) {
                    names.add(name);
                }
                for (Method method : cls.getMethods()) {
                    if (isScan(method)) methods.add(method.toString());
                }
            }
            if (!methods.isEmpty()) scans.put(file, methods);
        }
        if (names.isEmpty() || scans.isEmpty()) return 0;
        int[] changed = {0};
        boolean added = false;
        for (var scan : scans.entrySet()) {
            DexPool pool = new DexPool(Opcodes.getDefault());
            for (ClassDef cls : UiCallsiteRewriter.read(scan.getKey()).getClasses()) {
                List<Method> methods = new ArrayList<>();
                for (Method method : cls.getMethods()) {
                    if (!scan.getValue().contains(method.toString())) { methods.add(method); continue; }
                    boolean avoidDexFile = canAvoidDexFile(method);
                    methods.add(new DexRewriter(new RewriterModule() {
                        @Override public Rewriter<String> getTypeRewriter(Rewriters rewriters) {
                            return type -> avoidDexFile && DEX.equals(type) ? BRIDGE : type;
                        }
                        @Override public Rewriter<Instruction> getInstructionRewriter(Rewriters rewriters) {
                            Rewriter<Instruction> original = super.getInstructionRewriter(rewriters);
                            return instruction -> {
                                if (!isEntries(instruction)) return original.rewrite(instruction);
                                changed[0]++;
                                if (instruction instanceof Instruction35c call) {
                                    return new ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1,
                                            call.getRegisterC(), 0, 0, 0, 0, ENTRY);
                                }
                                Instruction3rc call = (Instruction3rc) instruction;
                                return new ImmutableInstruction3rc(Opcode.INVOKE_STATIC_RANGE,
                                        call.getStartRegister(), 1, ENTRY);
                            };
                        }
                    }).getMethodRewriter().rewrite(method));
                }
                pool.internClass(new ImmutableClassDef(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(),
                        cls.getInterfaces(), cls.getSourceFile(), cls.getAnnotations(), cls.getFields(), methods));
            }
            if (!added) { pool.internClass(bridge(names)); added = true; }
            Path temporary = Files.createTempFile(directory, "therouter-", ".tmp");
            try {
                FileDataStore output = new FileDataStore(temporary.toFile());
                try { pool.writeTo(output); } finally { output.close(); }
                Files.move(temporary, scan.getKey(), StandardCopyOption.REPLACE_EXISTING);
            } finally { Files.deleteIfExists(temporary); }
        }
        return changed[0];
    }

    private static boolean isScan(Method method) {
        if (method.getImplementation() == null) return false;
        Set<String> strings = new HashSet<>();
        boolean source = false, entries = false;
        for (Instruction instruction : method.getImplementation().getInstructions()) {
            entries |= isEntries(instruction);
            if (!(instruction instanceof ReferenceInstruction reference)) continue;
            if (reference.getReference() instanceof StringReference string) strings.add(string.getString());
            if (reference.getReference() instanceof FieldReference field) {
                source |= "Landroid/content/pm/ApplicationInfo;".equals(field.getDefiningClass())
                        && "sourceDir".equals(field.getName()) && "Ljava/lang/String;".equals(field.getType());
            }
        }
        // ponytail: 仅接管三个已知标记和 sourceDir 同处一个方法的直接扫描；拆分或反射扫描继续拒绝构建。
        return source && entries && strings.containsAll(PREFIXES);
    }

    private static boolean isEntries(Instruction instruction) {
        if (instruction.getOpcode() != Opcode.INVOKE_VIRTUAL
                && instruction.getOpcode() != Opcode.INVOKE_VIRTUAL_RANGE) return false;
        if (!(instruction instanceof ReferenceInstruction reference)
                || !(reference.getReference() instanceof MethodReference method)) return false;
        return DEX.equals(method.getDefiningClass()) && "entries".equals(method.getName())
                && ENUM.equals(method.getReturnType()) && method.getParameterTypes().isEmpty();
    }

    private static boolean canAvoidDexFile(Method method) {
        if (method.getParameterTypes().stream().anyMatch(type -> type.toString().contains(DEX))
                || method.getReturnType().contains(DEX)) return false;
        boolean constructor = false;
        for (Instruction instruction : method.getImplementation().getInstructions()) {
            if (!(instruction instanceof ReferenceInstruction reference)) continue;
            if (reference.getReference() instanceof TypeReference type && type.getType().contains(DEX)
                    && !(DEX.equals(type.getType()) && instruction.getOpcode() == Opcode.NEW_INSTANCE)) return false;
            if (reference.getReference() instanceof FieldReference field && field.getType().contains(DEX)) return false;
            if (!(reference.getReference() instanceof MethodReference call)) continue;
            if (!DEX.equals(call.getDefiningClass())) {
                if (call.getParameterTypes().stream().anyMatch(type -> type.toString().contains(DEX)
                        || "Ljava/lang/AutoCloseable;".contentEquals(type)
                        || "Ljava/io/Closeable;".contentEquals(type))
                        || call.getReturnType().contains(DEX)) return false;
                continue;
            }
            if ("<init>".equals(call.getName()) && call.getParameterTypes().equals(List.of("Ljava/lang/String;"))
                    && "V".equals(call.getReturnType())) constructor = true;
            else if (!isEntries(instruction) && !("close".equals(call.getName())
                    && call.getParameterTypes().isEmpty() && "V".equals(call.getReturnType()))) return false;
        }
        // ponytail: 仅消除只构造、枚举及关闭的已知扫描句柄；其他 DexFile 用法仍保留真实对象。
        return constructor;
    }

    private static ClassDef bridge(Set<String> names) {
        MethodImplementationBuilder code = new MethodImplementationBuilder(3);
        code.addInstruction(new BuilderInstruction31c(Opcode.CONST_STRING_JUMBO, 0,
                new ImmutableStringReference(String.join("\n", names))));
        code.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 1, new ImmutableStringReference("\n")));
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "split", List.of("Ljava/lang/String;"), "[Ljava/lang/String;")));
        code.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/util/Arrays;", "asList", List.of("[Ljava/lang/Object;"), "Ljava/util/List;")));
        code.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        code.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/util/Collections;", "enumeration", List.of("Ljava/util/Collection;"), ENUM)));
        code.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        code.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method method = new ImmutableMethod(BRIDGE, "entries", List.of(new ImmutableMethodParameter("Ljava/lang/Object;", Set.of(), null)),
                ENUM, 9, Set.of(), Set.of(), code.getMethodImplementation());
        MethodImplementationBuilder init = new MethodImplementationBuilder(2);
        init.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Object;", "<init>", List.of(), "V")));
        init.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method constructor = new ImmutableMethod(BRIDGE, "<init>",
                List.of(new ImmutableMethodParameter("Ljava/lang/String;", Set.of(), null)), "V",
                AccessFlags.PUBLIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(), Set.of(), Set.of(), init.getMethodImplementation());
        MethodImplementationBuilder close = new MethodImplementationBuilder(1);
        close.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method closeMethod = new ImmutableMethod(BRIDGE, "close", List.of(), "V", 1,
                Set.of(), Set.of(), close.getMethodImplementation());
        return new ImmutableClassDef(BRIDGE, 17, "Ljava/lang/Object;", List.of(), null,
                Set.of(), List.of(), List.of(method, constructor, closeMethod));
    }
}
