package com.yqsh.protector.packer;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/** 从解包 DEX 生成必保业务方法清单：模块名<TAB>完整描述符。 */
public final class BusinessMethodList {
    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            throw new IllegalArgumentException("用法：dex目录 输出文件 类前缀,类前缀...");
        }
        Path root = Path.of(args[0]);
        Path output = Path.of(args[1]);
        String[] prefixes = args[2].split(",");
        List<String> rows = new ArrayList<>();
        try (var files = Files.list(root)) {
            for (Path file : files.filter(p -> p.getFileName().toString().matches("classes[0-9]*\\.dex"))
                    .sorted().toList()) {
                DexBackedDexFile dex = new DexBackedDexFile(Opcodes.getDefault(), Files.readAllBytes(file));
                for (ClassDef cls : dex.getClasses()) {
                    String type = cls.getType();
                    if (!startsWithAny(type, prefixes) || excluded(type)) continue;
                    for (Method method : cls.getMethods()) {
                        if (method.getImplementation() == null
                                || method.getName().startsWith("<")
                                || AccessFlags.NATIVE.isSet(method.getAccessFlags())
                                || AccessFlags.ABSTRACT.isSet(method.getAccessFlags())
                                || AccessFlags.SYNTHETIC.isSet(method.getAccessFlags())
                                || AccessFlags.BRIDGE.isSet(method.getAccessFlags())) continue;
                        String descriptor = Pvm2Report.descriptor(method);
                        if (descriptor.contains("Lkotlin/coroutines/Continuation;")) continue;
                        rows.add("base\t" + descriptor);
                    }
                }
            }
        }
        rows.sort(Comparator.naturalOrder());
        Files.write(output, rows);
        System.out.println("业务必保候选方法=" + rows.size() + " -> " + output);
    }

    private static boolean startsWithAny(String type, String[] prefixes) {
        for (String prefix : prefixes) {
            String normalized = prefix.startsWith("L") ? prefix : "L" + prefix;
            if (type.startsWith(normalized)) return true;
        }
        return false;
    }

    private static boolean excluded(String type) {
        return type.contains("$")
                || type.contains("/databinding/")
                || type.contains("/activity/")
                || type.contains("/fragment/")
                || type.contains("/adapter/")
                || type.contains("/dialog/")
                || type.contains("/BuildConfig;")
                || type.matches(".*\\/R(\\$[A-Za-z0-9_]+)?;");
    }

    private BusinessMethodList() {}
}
