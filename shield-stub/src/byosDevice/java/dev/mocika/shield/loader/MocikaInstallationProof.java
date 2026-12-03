package dev.mocika.shield.loader;

import android.content.Context;
import android.os.Looper;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Base64;
import org.json.JSONObject;

/** 使用同一 BYOS 安装密钥证明持钥；账号、挑战、防重放与授权由业务服务端验证。 */
public final class MocikaInstallationProof {
    private static final String PURPOSE = "shellsmith-business-login-v1";
    private MocikaInstallationProof() {}

    public static String createBusinessLoginProof(Context context, String challengeJson) {
        if (context == null || Looper.myLooper() == Looper.getMainLooper()) {
            throw new IllegalArgumentException("须在工作线程提供应用 Context");
        }
        try {
            if (!ByosRiskEvents.enabled(context) || blocked()) {
                throw new SecurityException("B01");
            }
            String endpoint = ByosRiskEvents.configuration(context).getString("server_url");
            ByosKeyClient.endpoint(endpoint);
            while (endpoint.endsWith("/")) endpoint = endpoint.substring(0, endpoint.length() - 1);
            String certificate = Ld.getSignatureSha256(context);
            JSONObject proof = create(ByosProof.deviceKey(context, endpoint, certificate), endpoint,
                    context.getPackageName(), certificate, challengeJson, System.currentTimeMillis() / 1000);
            if (blocked()) throw new SecurityException("B01");
            return proof.toString();
        } catch (Exception error) {
            // 不把挑战、配置、系统密钥别名或原始异常带入日志。
            throw new SecurityException(error instanceof SecurityException
                    && "B01".equals(error.getMessage()) ? "B01" : "B02");
        }
    }

    private static boolean blocked() {
        return RuntimeSecurity.remoteAccessRevoked() || (Ld.r() & 8) != 0;
    }

    static JSONObject create(KeyPair key, String endpoint, String pkg, String certificate,
            String challengeJson, long now) throws Exception {
        if (challengeJson == null || challengeJson.length() > 4096) throw new SecurityException("B02");
        JSONObject challenge = new JSONObject(challengeJson);
        if (challenge.length() != 6 || integer(challenge, "version") != 1) throw new SecurityException("B02");
        String audience = string(challenge, "audience");
        URI origin = ByosKeyClient.endpoint(audience);
        if (!origin.getRawPath().isEmpty() || origin.getPort() == 0 || origin.getPort() > 65535
                || !origin.toASCIIString().equals(audience)) throw new SecurityException("B02");
        String attempt = string(challenge, "attempt_id"), nonce = string(challenge, "nonce");
        if (!attempt.matches("[A-Za-z0-9_-]{16,128}") || !nonce.matches("[A-Za-z0-9_-]{43}")) {
            throw new SecurityException("B02");
        }
        byte[] random = Base64.getUrlDecoder().decode(nonce);
        if (random.length != 32 || !Base64.getUrlEncoder().withoutPadding().encodeToString(random).equals(nonce)) {
            throw new SecurityException("B02");
        }
        long issued = integer(challenge, "issued_at"), expires = integer(challenge, "expires_at");
        if (issued < 0 || expires > 4102444800L || expires <= issued || expires - issued > 120
                || now < 0 || issued > now + 30 || expires <= now) throw new SecurityException("B02");
        if (!pkg.matches("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+")
                || pkg.length() > 255 || !certificate.matches("[0-9A-F]{64}")) throw new SecurityException("B02");
        String publicKey = Base64.getEncoder().encodeToString(key.getPublic().getEncoded());
        String installation = ByosRiskEvents.hex(MessageDigest.getInstance("SHA-256")
                .digest(key.getPublic().getEncoded()));
        JSONObject proof = new JSONObject().put("version", 1).put("purpose", PURPOSE)
                .put("byos_endpoint", endpoint).put("audience", audience).put("attempt_id", attempt)
                .put("nonce", nonce).put("issued_at", issued).put("expires_at", expires)
                .put("package_name", pkg).put("certificate_sha256", certificate)
                .put("installation_id", installation).put("public_key", publicKey)
                .put("signature_algorithm", "ECDSA_P256_SHA256_DER");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key.getPrivate()); signer.update(canonical(proof));
        return proof.put("signature", Base64.getEncoder().encodeToString(signer.sign()));
    }

    static byte[] canonical(JSONObject proof) throws Exception {
        return String.join("\n", PURPOSE, string(proof, "byos_endpoint"), string(proof, "audience"),
                string(proof, "attempt_id"), string(proof, "nonce"),
                Long.toString(integer(proof, "issued_at")), Long.toString(integer(proof, "expires_at")),
                string(proof, "package_name"), string(proof, "certificate_sha256"),
                string(proof, "installation_id"), string(proof, "public_key")).getBytes(StandardCharsets.UTF_8);
    }

    private static String string(JSONObject json, String name) throws Exception {
        Object value = json.get(name);
        if (!(value instanceof String)) throw new SecurityException("B02");
        return (String) value;
    }

    private static long integer(JSONObject json, String name) throws Exception {
        Object value = json.get(name);
        if (!(value instanceof Integer) && !(value instanceof Long)) throw new SecurityException("B02");
        return ((Number) value).longValue();
    }
}
