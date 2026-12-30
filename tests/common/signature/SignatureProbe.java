package org.chrysalis.bootstrap;

import android.content.pm.PackageManager;
import android.content.pm.Signature;
import com.android.apksig.ApkVerifier;
import java.io.File;

final class ChrysalisSignatureProvider extends android.content.ContentProvider {
    public native boolean onCreate();
}

public final class SignatureProbe {
    private static Signature signer(String path) throws Exception {
        ApkVerifier.Result result = new ApkVerifier.Builder(new File(path))
                .setMinCheckedPlatformVersion(28).setMaxCheckedPlatformVersion(36)
                .build().verify();
        if (!result.isVerified()) throw new AssertionError(result.getErrors());
        return new Signature(result.getSignerCertificates().get(0).getEncoded());
    }

    public static void main(String[] args) throws Exception {
        System.load(args[0]);
        Signature good = signer("valid.apk"), other = signer("other.apk");
        Signature stripped = signer("stripped.apk");
        ChrysalisSignatureProvider provider = new ChrysalisSignatureProvider();
        for (int api : new int[]{21, 27, 28, 35, 36}) {
            android.os.Build.VERSION.SDK_INT = api;
            PackageManager.current = new Signature[]{good};
            if (!provider.onCreate()) throw new AssertionError("valid certificate rejected");
            for (Signature[] bad : new Signature[][]{{other}, {stripped}, {}, {good, other}, {null}, null}) {
                PackageManager.current = bad;
                try {
                    provider.onCreate();
                    throw new AssertionError("bad signer set accepted");
                } catch (SecurityException expected) {
                    // The generated DEX must throw, even if its boolean result is ignored.
                }
            }
        }
        System.out.println("DEX signer probe passed current, re-signed, stripped, missing and multiple signer cases");
    }
}
