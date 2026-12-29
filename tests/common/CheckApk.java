import com.android.apksig.ApkVerifier;
import java.io.File;

class CheckApk {
    public static void main(String[] args) throws Exception {
        ApkVerifier.Result result = new ApkVerifier.Builder(new File(args[0]))
                .setMinCheckedPlatformVersion(34)
                .setMaxCheckedPlatformVersion(36)
                .build().verify();
        if (!result.isVerified() || !result.isVerifiedUsingV2Scheme()) {
            throw new AssertionError(result.getAllErrors());
        }
        System.out.println("Android apksig v2 verified (API 34-36)");
    }
}
