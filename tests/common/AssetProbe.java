import java.util.zip.ZipFile;
import org.chrysalis.assets.ChrysalisAssets;
import org.chrysalis.test.AssetChecks;

public final class AssetProbe {
    public static void main(String[] args) throws Exception {
        try (ZipFile apk = new ZipFile("base.apk")) {
            ChrysalisAssets.Source source = name -> apk.getInputStream(apk.getEntry("assets/" + name));
            boolean reject = args.length > 1;
            try {
                System.load(args[0]);
                if (reject) throw new AssertionError("loaded modified APK");
            } catch (UnsatisfiedLinkError refused) {
                if (!reject) throw refused;
                AssetChecks.checkUnavailable(source);
                System.out.println("PASS rejected library and unavailable asset key");
                return;
            }
            AssetChecks.check(source);
            System.out.println(AssetChecks.PASS);
        }
    }
}
