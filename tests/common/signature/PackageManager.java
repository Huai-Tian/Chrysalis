package android.content.pm;

public class PackageManager {
    public static Signature[] current;

    public PackageInfo getPackageInfo(String name, int flags) {
        boolean modern = android.os.Build.VERSION.SDK_INT >= 28;
        if (!"demo.fixture".equals(name) || flags != (modern ? 0x08000000 : 64)) {
            throw new AssertionError("wrong package or API flags");
        }
        PackageInfo info = new PackageInfo();
        if (modern) info.signingInfo = new SigningInfo(current);
        else info.signatures = current;
        return info;
    }
}
