package dev.mocika.shield.loader;

import android.content.Context;

/** 仅供业务编译；加固后由设备批准 BYOS 运行时提供安装持钥证明。 */
public final class MocikaInstallationProof {
    private MocikaInstallationProof() {}
    public static String createBusinessLoginProof(Context context, String challengeJson) {
        throw new UnsupportedOperationException("需要 Shellsmith 设备批准运行时");
    }
}
