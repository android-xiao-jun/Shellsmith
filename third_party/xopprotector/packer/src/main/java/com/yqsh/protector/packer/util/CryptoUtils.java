package com.yqsh.protector.packer.util;

import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Crypto helpers shared by packer and matching native crypto/aes.* / sha256.*.
 * AES-128-GCM for code.bin method bodies and key tables; HKDF-SHA256 (RFC 5869)
 * for the key ladder; PSO4 SO function regions use per-region HKDF + ChaCha20.
 * 所有派生编码必须与 {@code shield-stub/src/main/rust/src/native_so.rs} 一致。
 */
public final class CryptoUtils {
    public static final int AES_KEY_LEN = 16;
    public static final int GCM_NONCE_LEN = 12;
    public static final int GCM_TAG_LEN = 16;
    /** SO 函数区域使用 ChaCha20，派生密钥固定 32 字节。 */
    public static final int SO_REGION_KEY_LEN = 32;
    /** 区域密钥派生域；任何字段变化都必须同步 native_so.rs。 */
    private static final byte[] SO_REGION_DOMAIN =
            "mocika-shield/native-so/region/v2".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    /** SHA-256 / HMAC-SHA256 output length. */
    public static final int SHA256_LEN = 32;
    /** RFC 5869: N = ceil(L / HashLen) must be &lt;= 255. */
    public static final int HKDF_MAX_OUT_LEN = 255 * SHA256_LEN;

    private CryptoUtils() {
    }

    /**
     * AES-128-GCM encrypt. Returns {@code nonce(12) || ciphertext || tag(16)}.
     */
    public static byte[] aesGcmEncrypt(byte[] key, byte[] plain) throws Exception {
        if (key == null || key.length != AES_KEY_LEN || plain == null) {
            throw new IllegalArgumentException("invalid AES-GCM args");
        }
        byte[] nonce = new byte[GCM_NONCE_LEN];
        new SecureRandom().nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(GCM_TAG_LEN * 8, nonce));
        byte[] ctAndTag = cipher.doFinal(plain);
        byte[] out = new byte[GCM_NONCE_LEN + ctAndTag.length];
        System.arraycopy(nonce, 0, out, 0, GCM_NONCE_LEN);
        System.arraycopy(ctAndTag, 0, out, GCM_NONCE_LEN, ctAndTag.length);
        return out;
    }

    /**
     * AES-128-CTR with all-zero IV (size-preserving). Same key+IV on decrypt.
     */
    public static byte[] aesCtrCrypt(byte[] key, byte[] data) throws Exception {
        if (key == null || key.length != AES_KEY_LEN || data == null) {
            throw new IllegalArgumentException("invalid AES-CTR args");
        }
        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                new IvParameterSpec(new byte[16]));
        return cipher.doFinal(data);
    }

    /** RC4 matching FreeBSD/native rc4.c (SO .bitcode size-preserving encrypt). */
    public static byte[] rc4Crypt(byte[] key, byte[] in) {
        if (key == null || key.length == 0 || in == null) {
            return null;
        }
        byte[] perm = new byte[256];
        for (int i = 0; i < 256; i++) {
            perm[i] = (byte) i;
        }
        int j = 0;
        for (int i = 0; i < 256; i++) {
            j = (j + (perm[i] & 0xff) + (key[i % key.length] & 0xff)) & 0xff;
            byte tmp = perm[i];
            perm[i] = perm[j];
            perm[j] = tmp;
        }
        byte[] out = new byte[in.length];
        int i = 0;
        j = 0;
        for (int n = 0; n < in.length; n++) {
            i = (i + 1) & 0xff;
            j = (j + (perm[i] & 0xff)) & 0xff;
            byte tmp = perm[i];
            perm[i] = perm[j];
            perm[j] = tmp;
            int k = ((perm[i] & 0xff) + (perm[j] & 0xff)) & 0xff;
            out[n] = (byte) (in[n] ^ perm[k]);
        }
        return out;
    }

    /**
     * PSO4 区域子密钥：HKDF-SHA256(master, info=域 || 库名 || ELF class/machine || 文件偏移/长度)。
     * <p>
     * 每次调用只用于一个函数区域，且 ABI（ELF class/machine）与区域位置都进入 info，
     * 因此不同区域、不同 ABI 不会复用 ChaCha20 密钥流。运行时实现必须与
     * {@code shield-stub/src/main/rust/src/native_so.rs} 的 {@code derive_region_key} 完全一致。
     */
    public static byte[] deriveSoRegionKey(byte[] masterKey, String name, int elfClass, int machine,
                                           long offset, long size) {
        if (masterKey == null || masterKey.length != AES_KEY_LEN) {
            throw new IllegalArgumentException("invalid SO region master key");
        }
        if (name == null || name.isEmpty() || name.length() > 255) {
            throw new IllegalArgumentException("invalid SO region name");
        }
        if ((elfClass != 1 && elfClass != 2) || machine < 0 || machine > 0xffff
                || offset < 0 || size <= 0) {
            throw new IllegalArgumentException("invalid SO region bounds");
        }
        byte[] encodedName = name.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        ByteArrayOutputStream info = new ByteArrayOutputStream(SO_REGION_DOMAIN.length + encodedName.length + 21);
        info.write(SO_REGION_DOMAIN, 0, SO_REGION_DOMAIN.length);
        info.write(0);
        info.write(encodedName, 0, encodedName.length);
        info.write(elfClass);
        info.write(machine & 0xff);
        info.write((machine >>> 8) & 0xff);
        for (int shift = 0; shift < 64; shift += 8) info.write((int) (offset >>> shift) & 0xff);
        for (int shift = 0; shift < 64; shift += 8) info.write((int) (size >>> shift) & 0xff);
        return hkdfSha256(masterKey, null, info.toByteArray(), SO_REGION_KEY_LEN);
    }

    /**
     * ChaCha20（RFC 8439，96 位 nonce、32 位计数器）对称加解密。
     * PSO4 每个区域使用独立派生密钥和全零 nonce，从计数器 0 开始。
     */
    public static byte[] chacha20Crypt(byte[] key, byte[] nonce, int counter, byte[] data) {
        if (key == null || key.length != SO_REGION_KEY_LEN || nonce == null
                || nonce.length != GCM_NONCE_LEN || data == null || counter < 0) {
            throw new IllegalArgumentException("invalid ChaCha20 args");
        }
        try {
            Cipher cipher = Cipher.getInstance("ChaCha20");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"),
                    new ChaCha20ParameterSpec(nonce, counter));
            return cipher.doFinal(data);
        } catch (Exception error) {
            throw new IllegalStateException("ChaCha20 unavailable", error);
        }
    }

    /** 用区域子密钥加密/解密一段函数机器码；nonce 全零，计数器从 0 开始。 */
    public static byte[] soRegionCrypt(byte[] regionKey, byte[] data) {
        return chacha20Crypt(regionKey, new byte[GCM_NONCE_LEN], 0, data);
    }

    public static String toHex(byte[] data) {
        if (data == null) return "";
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) {
            sb.append(String.format("%02x", b & 0xff));
        }
        return sb.toString();
    }

    /**
     * HMAC-SHA256. Empty {@code data} is allowed (RFC 2104).
     */
    public static byte[] hmacSha256(byte[] key, byte[] data) {
        if (key == null || key.length == 0) {
            throw new IllegalArgumentException("HMAC key required");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data != null ? data : new byte[0]);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    /**
     * HKDF-SHA256 (RFC 5869 Extract-then-Expand).
     * {@code salt == null} or empty → HashLen zero bytes (RFC default).
     * {@code info == null} → empty info.
     */
    public static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int outLen) {
        if (ikm == null) {
            throw new IllegalArgumentException("HKDF IKM required");
        }
        if (outLen <= 0 || outLen > HKDF_MAX_OUT_LEN) {
            throw new IllegalArgumentException("HKDF outLen out of range: " + outLen);
        }
        byte[] saltKey = (salt == null || salt.length == 0)
                ? new byte[SHA256_LEN]
                : salt;
        byte[] prk = hmacSha256(saltKey, ikm);
        try {
            return hkdfExpand(prk, info != null ? info : new byte[0], outLen);
        } finally {
            Arrays.fill(prk, (byte) 0);
            if (salt == null || salt.length == 0) {
                Arrays.fill(saltKey, (byte) 0);
            }
        }
    }

    private static byte[] hkdfExpand(byte[] prk, byte[] info, int outLen) {
        int n = (outLen + SHA256_LEN - 1) / SHA256_LEN;
        byte[] okm = new byte[outLen];
        byte[] t = new byte[0];
        int filled = 0;
        try {
            for (int i = 1; i <= n; i++) {
                byte[] block = new byte[t.length + info.length + 1];
                System.arraycopy(t, 0, block, 0, t.length);
                System.arraycopy(info, 0, block, t.length, info.length);
                block[block.length - 1] = (byte) i;
                t = hmacSha256(prk, block);
                Arrays.fill(block, (byte) 0);
                int copy = Math.min(SHA256_LEN, outLen - filled);
                System.arraycopy(t, 0, okm, filled, copy);
                filled += copy;
            }
            return okm;
        } finally {
            Arrays.fill(t, (byte) 0);
        }
    }
}
