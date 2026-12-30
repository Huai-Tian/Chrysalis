package android.content;

import android.content.pm.PackageManager;

public class Context {
    public String getPackageName() { return "demo.fixture"; }
    public PackageManager getPackageManager() { return new PackageManager(); }
}
