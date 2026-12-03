package com.yqsh.protector.packer;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction35c;
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction3rc;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction3rc;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.android.tools.smali.dexlib2.rewriter.DexRewriter;
import com.android.tools.smali.dexlib2.rewriter.InstructionRewriter;
import com.android.tools.smali.dexlib2.rewriter.Rewriter;
import com.android.tools.smali.dexlib2.rewriter.RewriterModule;
import com.android.tools.smali.dexlib2.rewriter.Rewriters;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

/** 将资源读取及 Context/Resources 子类的虚调用接入 PAS2 桥。 */
public final class AssetCallsiteRewriter {
    private static final String ASSET_MANAGER = "Landroid/content/res/AssetManager;";
    private static final String CONTEXT = "Landroid/content/Context;";
    private static final String RESOURCES = "Landroid/content/res/Resources;";
    private static final String INPUT_STREAM = "Ljava/io/InputStream;";
    private static final String ASSET_FD = "Landroid/content/res/AssetFileDescriptor;";

    private AssetCallsiteRewriter() {
    }

    public static int rewrite(List<File> dexFiles, String bridge, String bridgeMethod) throws IOException {
        if (bridge == null || !bridge.startsWith("L") || !bridge.endsWith(";")) {
            throw new IOException("invalid assets bridge descriptor: " + bridge);
        }
        Map<String, String> parents = new HashMap<>();
        for (File file : dexFiles) for (ClassDef cls : UiCallsiteRewriter.read(file.toPath()).getClasses()) {
            parents.put(cls.getType(), cls.getSuperclass());
        }
        // ponytail: 平台类不在业务 DEX 中；确认常见 Context 父类，其余平台分支需补 SDK 继承索引。
        for (String type : List.of("android/content/ContextWrapper", "android/view/ContextThemeWrapper",
                "android/app/Activity", "android/app/Service", "android/app/Application",
                "android/app/IntentService", "android/app/job/JobService", "android/app/backup/BackupAgent")) {
            parents.put("L" + type + ";", CONTEXT);
        }
        AtomicInteger changed = new AtomicInteger();
        for (File file : dexFiles) rewriteDex(file, bridge, bridgeMethod, parents, changed);
        return changed.get();
    }

    private static void rewriteDex(File dexFile, String bridge, String bridgeMethod,
                                   Map<String, String> parents, AtomicInteger changed) throws IOException {
        DexBackedDexFile dex;
        try (BufferedInputStream input = new BufferedInputStream(new FileInputStream(dexFile))) {
            dex = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), input);
        }
        RewriterModule module = new RewriterModule() {
            @Override public Rewriter<Instruction> getInstructionRewriter(Rewriters rewriters) {
                InstructionRewriter base = new InstructionRewriter(rewriters);
                return instruction -> maybeRewrite(
                        base.rewrite(instruction), bridge, bridgeMethod, parents, changed);
            }
        };
        var rewritten = ImmutableDexFile.of(new DexRewriter(module).getDexFileRewriter().rewrite(dex));
        DexPool pool = new DexPool(Opcodes.getDefault());
        for (ClassDef cls : rewritten.getClasses()) pool.internClass(cls);
        File temp = new File(dexFile.getParentFile(), dexFile.getName() + ".assets.tmp");
        try {
            FileDataStore output = new FileDataStore(temp);
            try { pool.writeTo(output); } finally { output.close(); }
            Files.move(temp.toPath(), dexFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
        } finally { Files.deleteIfExists(temp.toPath()); }
    }

    private static Instruction maybeRewrite(Instruction instruction, String bridge,
                                            String bridgeMethod, Map<String, String> parents,
                                            AtomicInteger changed) {
        // 保留 super 的直接分派；改成虚调用会递归进入 getAssets 覆盖方法。
        if (instruction.getOpcode() != Opcode.INVOKE_VIRTUAL
                && instruction.getOpcode() != Opcode.INVOKE_VIRTUAL_RANGE) return instruction;
        MethodReference reference;
        if (instruction instanceof Instruction35c invoke
                && invoke.getReference() instanceof MethodReference method) {
            reference = method;
            if (!isAssetAccess(reference, parents)) return instruction;
            changed.incrementAndGet();
            return new ImmutableInstruction35c(
                    Opcode.INVOKE_STATIC,
                    invoke.getRegisterCount(), invoke.getRegisterC(), invoke.getRegisterD(),
                    invoke.getRegisterE(), invoke.getRegisterF(), invoke.getRegisterG(),
                    bridgeReference(bridge, bridgeMethod, reference, parents));
        }
        if (instruction instanceof Instruction3rc invoke
                && invoke.getReference() instanceof MethodReference method) {
            reference = method;
            if (!isAssetAccess(reference, parents)) return instruction;
            changed.incrementAndGet();
            return new ImmutableInstruction3rc(
                    Opcode.INVOKE_STATIC_RANGE, invoke.getStartRegister(), invoke.getRegisterCount(),
                    bridgeReference(bridge, bridgeMethod, reference, parents));
        }
        return instruction;
    }

    private static boolean isAssetAccess(MethodReference method, Map<String, String> parents) {
        if (providerOwner(method, parents) != null) return true;
        if (!ASSET_MANAGER.equals(method.getDefiningClass())) return false;
        List<? extends CharSequence> params = method.getParameterTypes();
        if ("openFd".equals(method.getName()) && ASSET_FD.equals(method.getReturnType())) {
            return params.size() == 1 && "Ljava/lang/String;".contentEquals(params.get(0));
        }
        if (!"open".equals(method.getName()) || !INPUT_STREAM.equals(method.getReturnType())) {
            return false;
        }
        return (params.size() == 1 && "Ljava/lang/String;".contentEquals(params.get(0))) ||
                (params.size() == 2
                && "Ljava/lang/String;".contentEquals(params.get(0))
                && "I".contentEquals(params.get(1)));
    }

    private static String providerOwner(MethodReference method, Map<String, String> parents) {
        if (!"getAssets".equals(method.getName()) || !ASSET_MANAGER.equals(method.getReturnType())
                || !method.getParameterTypes().isEmpty()) return null;
        Set<String> seen = new HashSet<>();
        for (String owner = method.getDefiningClass(); owner != null && seen.add(owner); owner = parents.get(owner)) {
            if (CONTEXT.equals(owner) || RESOURCES.equals(owner)) return owner;
        }
        return null;
    }

    private static MethodReference bridgeReference(
            String bridge, String method, MethodReference original, Map<String, String> parents) {
        String owner = providerOwner(original, parents);
        if (owner != null) {
            return new ImmutableMethodReference(bridge, "assets", List.of(owner), ASSET_MANAGER);
        }
        boolean fd = "openFd".equals(original.getName());
        List<String> params = original.getParameterTypes().size() == 1
                ? List.of(ASSET_MANAGER, "Ljava/lang/String;")
                : List.of(ASSET_MANAGER, "Ljava/lang/String;", "I");
        return new ImmutableMethodReference(
                bridge, fd ? "openFd" : method, params, fd ? ASSET_FD : INPUT_STREAM);
    }
}
