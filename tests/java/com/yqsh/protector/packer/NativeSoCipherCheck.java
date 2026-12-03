package com.yqsh.protector.packer;

import com.yqsh.protector.packer.util.CryptoUtils;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

/** PSO4 区域密钥派生与 ChaCha20 的跨语言 KAT；运行时由 Rust native_so.rs 同组向量校验。 */
public final class NativeSoCipherCheck {
    private static final HexFormat HEX = HexFormat.of();

    public static void main(String[] args) throws Exception {
        byte[] master = new byte[16];
        for (int i = 0; i < master.length; i++) master[i] = (byte) i;
        byte[] key = CryptoUtils.deriveSoRegionKey(master, "libreview.so", 2, 183, 0x140, 260);
        assertHex(key, "08cbd0e9294969318dbf13a3937b23991af67f44f54640e3eaaa0c9af35e2d5d",
                "区域密钥派生");
        byte[] arm = CryptoUtils.deriveSoRegionKey(master, "libreview.so", 1, 40, 0x140, 260);
        if (Arrays.equals(key, arm)) throw new AssertionError("不同 ABI 派生了相同区域密钥");

        byte[] plain = new byte[64];
        for (int i = 0; i < plain.length; i++) plain[i] = (byte) i;
        byte[] encrypted = CryptoUtils.soRegionCrypt(key, plain);
        assertHex(encrypted,
                "eafd25707496960bc985b04875ca1b0cbf8109a9ebc41bef1a16529cf0504203"
                        + "37108c6338a6bfd4f139f3a0c6ff9fa2f74e59be6a909c75a751870b82e47d31",
                "区域 ChaCha20");
        if (!Arrays.equals(plain, CryptoUtils.soRegionCrypt(key, encrypted))) {
            throw new AssertionError("区域 ChaCha20 不可逆");
        }

        // RFC 8439 §2.4.2：计数器参数必须与 Rust StreamCipherSeek 的块语义一致。
        byte[] rfcKey = new byte[32];
        for (int i = 0; i < rfcKey.length; i++) rfcKey[i] = (byte) i;
        byte[] rfcNonce = HEX.parseHex("000000000000004a00000000");
        byte[] rfcPlain = ("Ladies and Gentlemen of the class of '99: If I could offer you "
                + "only one tip for the future, sunscreen would be it.")
                .getBytes(StandardCharsets.US_ASCII);
        byte[] rfcCipher = CryptoUtils.chacha20Crypt(rfcKey, rfcNonce, 1, rfcPlain);
        assertHex(Arrays.copyOf(rfcCipher, 32),
                "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b",
                "RFC 8439 计数器语义");

        // 表格式必须是 PSO4，且 GCM 认证明文同样绑定 PSO4，防止降级到旧解析。
        BusinessSoProtector.Entry entry =
                new BusinessSoProtector.Entry("libtest.so", new byte[16]);
        entry.ciphertextHashes.add(java.security.MessageDigest.getInstance("SHA-256")
                .digest(new byte[] {1}));
        byte[] wrap = new byte[16];
        byte[] blob = BusinessSoProtector.buildFunctionSokeysBlob(java.util.List.of(entry), wrap);
        assertHex(Arrays.copyOf(blob, 4), "50534f34", "PSO4 外部标识");
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(javax.crypto.Cipher.DECRYPT_MODE,
                new javax.crypto.spec.SecretKeySpec(wrap, "AES"),
                new javax.crypto.spec.GCMParameterSpec(128, Arrays.copyOfRange(blob, 4, 16)));
        byte[] table = cipher.doFinal(blob, 16, blob.length - 16);
        assertHex(Arrays.copyOf(table, 4), "50534f34", "PSO4 认证明文标识");
        System.out.println("PSO4 区域密钥派生、ChaCha20 KAT 与表格式检查通过");
    }

    private static void assertHex(byte[] actual, String expected, String label) {
        String value = HEX.formatHex(actual);
        if (!value.equals(expected)) {
            throw new AssertionError(label + " 不一致：期望 " + expected + "，实际 " + value);
        }
    }

    private NativeSoCipherCheck() {}
}
