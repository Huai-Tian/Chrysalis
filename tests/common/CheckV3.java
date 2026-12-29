import com.android.apksig.ApkVerifier;
import java.io.File;

// Exercise the official verifier's platform selection without starting a JVM for each API level.
public final class CheckV3 {
    private static ApkVerifier.Result check(String path, int min, int max) throws Exception {
        return new ApkVerifier.Builder(new File(path))
                .setMinCheckedPlatformVersion(min)
                .setMaxCheckedPlatformVersion(max)
                .build().verify();
    }

    public static void main(String[] files) throws Exception {
        ApkVerifier.Result both = check(files[0], 24, 36);
        if (!both.isVerified() || !both.isVerifiedUsingV2Scheme() || !both.isVerifiedUsingV3Scheme()) {
            throw new AssertionError("API 24-36 requires both schemes: " + both.getErrors());
        }
        for (int api = 28; api <= 36; ++api) {
            ApkVerifier.Result valid = check(files[0], api, api);
            if (!valid.isVerified() || !valid.isVerifiedUsingV3Scheme()) {
                throw new AssertionError("API " + api + ": " + valid.getErrors());
            }
            for (int i = 1; i < files.length; ++i) {
                if (check(files[i], api, api).isVerified()) {
                    throw new AssertionError("API " + api + " accepted " + files[i]);
                }
            }
            System.out.println("apksig API " + api + " verified v3 and rejected tampering");
        }
    }
}
