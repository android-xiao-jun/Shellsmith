package dev.shellsmith.offlinekeys;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** 管理员经授权 USB 预置，业务仅能按实际 UID、包名与证书取得自己构建的密钥。 */
public final class KeyProvider extends ContentProvider {
    private static final String ALIAS = "shellsmith.offline.master.v1";
    @Override public boolean onCreate() { return true; }

    @Override public synchronized Bundle call(String method, String token, Bundle extras) {
        if (token == null || !token.matches("[A-Za-z0-9_-]{1,256}")) throw new SecurityException("O01");
        int uid = Binder.getCallingUid();
        boolean administrator = uid == 0 || uid == 2000;
        if (!"fetch".equals(method) && !administrator) throw new SecurityException("O02");
        byte[] clear = null;
        try {
            var preferences = getContext().getSharedPreferences("keys", 0);
            Bundle reply = new Bundle();
            if ("status".equals(method)) {
                reply.putBoolean("provisioned", preferences.contains(token));
            } else if ("revoke".equals(method)) {
                if (!preferences.edit().remove(token).commit()) throw new SecurityException("O03");
            } else if ("provision".equals(method)) {
                String name = extras.getString("package"), certificate = extras.getString("certificate"), hex = extras.getString("key");
                if (name == null || !name.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")
                        || certificate == null || !certificate.matches("[A-Fa-f0-9]{64}")
                        || hex == null || !hex.matches("[A-Fa-f0-9]{64}")) throw new SecurityException("O04");
                byte[] key = new byte[32];
                for (int i = 0; i < key.length; i++) key[i] = (byte)Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
                clear = key;
                String digest = certificate.toUpperCase(java.util.Locale.ROOT);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, master());
                cipher.updateAAD(binding(token, name, digest));
                JSONObject record = new JSONObject().put("package", name).put("certificate", digest)
                        .put("iv", Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
                        .put("wrapped", Base64.encodeToString(cipher.doFinal(key), Base64.NO_WRAP));
                if (!preferences.edit().putString(token, record.toString()).commit()) throw new SecurityException("O03");
            } else if ("fetch".equals(method)) {
                String stored = preferences.getString(token, null);
                if (stored == null) throw new SecurityException("O05");
                JSONObject record = new JSONObject(stored);
                String name = record.getString("package"), certificate = record.getString("certificate");
                String caller = getCallingPackage();
                if (!name.equals(caller) || getContext().getPackageManager().getApplicationInfo(name, 0).uid != uid
                        || !certificate.equals(certificate(name))) throw new SecurityException("O06");
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, master(), new GCMParameterSpec(128, Base64.decode(record.getString("iv"), Base64.NO_WRAP)));
                cipher.updateAAD(binding(token, name, certificate));
                clear = cipher.doFinal(Base64.decode(record.getString("wrapped"), Base64.NO_WRAP));
                if (clear.length != 32) throw new SecurityException("O07");
                // Bundle 持有副本；返回数据按 IPC 交付，临时明文在 finally 清理。
                reply.putByteArray("ikm", clear.clone());
            } else throw new SecurityException("O08");
            reply.putBoolean("ok", true);
            return reply;
        } catch (SecurityException error) {
            throw error;
        } catch (Exception error) {
            throw new SecurityException("O09");
        } finally {
            if (clear != null) Arrays.fill(clear, (byte)0);
        }
    }

    private static byte[] binding(String token, String name, String certificate) {
        return (token + "\n" + name + "\n" + certificate).getBytes(StandardCharsets.UTF_8);
    }

    private SecretKey master() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (!store.containsAlias(ALIAS)) {
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
            generator.generateKey();
        }
        return (SecretKey)store.getKey(ALIAS, null);
    }

    private String certificate(String name) throws Exception {
        PackageManager manager = getContext().getPackageManager();
        byte[] certificate;
        if (android.os.Build.VERSION.SDK_INT >= 28) {
            PackageInfo info = manager.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES);
            if (info.signingInfo == null || info.signingInfo.hasMultipleSigners()) throw new SecurityException("O10");
            certificate = info.signingInfo.getApkContentsSigners()[0].toByteArray();
        } else {
            PackageInfo info = manager.getPackageInfo(name, PackageManager.GET_SIGNATURES);
            if (info.signatures == null || info.signatures.length != 1) throw new SecurityException("O10");
            certificate = info.signatures[0].toByteArray();
        }
        StringBuilder text = new StringBuilder();
        for (byte value : MessageDigest.getInstance("SHA-256").digest(certificate)) text.append(String.format(java.util.Locale.ROOT, "%02X", value & 255));
        return text.toString();
    }

    @Override public Cursor query(Uri uri, String[] projection, String selection, String[] args, String order) { throw new SecurityException("O08"); }
    @Override public String getType(Uri uri) { return null; }
    @Override public Uri insert(Uri uri, ContentValues values) { throw new SecurityException("O08"); }
    @Override public int delete(Uri uri, String selection, String[] args) { throw new SecurityException("O08"); }
    @Override public int update(Uri uri, ContentValues values, String selection, String[] args) { throw new SecurityException("O08"); }
}
