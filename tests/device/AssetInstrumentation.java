package org.chrysalis.test;

import android.app.Activity;
import android.app.Instrumentation;
import android.os.Bundle;
import java.io.InputStream;
import java.util.Arrays;
import org.chrysalis.assets.ChrysalisAssets;

/** Separate test-only APK, signed with the same local test identity as the owned fixture. */
public final class AssetInstrumentation extends Instrumentation {
    private boolean metadata;

    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        metadata = "true".equals(arguments.getString("metadata"));
        start();
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        try {
            ChrysalisAssets.Source source = getTargetContext().getAssets()::open;
            if (metadata) {
                String name = "dexopt/baseline.profm";
                try (InputStream expected = getContext().getAssets().open("reference.bin");
                     InputStream actual = ChrysalisAssets.open(source, name);
                     InputStream sealed = source.open(name)) {
                    byte[] data = actual.readAllBytes();
                    if (data.length == 0 || !Arrays.equals(expected.readAllBytes(), data)) {
                        throw new AssertionError("reference mismatch");
                    }
                    byte[] changed = sealed.readAllBytes();
                    changed[20] ^= 1;
                    AssetChecks.reject(changed, name);
                    result.putString("assets", "PASS baseline.profm " + data.length + " bytes, tamper rejected");
                }
            } else {
                AssetChecks.check(source);
                result.putString("assets", AssetChecks.PASS);
            }
            finish(Activity.RESULT_OK, result);
        } catch (Throwable failure) {
            result.putString("assets", android.util.Log.getStackTraceString(failure));
            finish(Activity.RESULT_CANCELED, result);
        }
    }
}
