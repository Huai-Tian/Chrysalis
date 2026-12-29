package org.chrysalis.selftest;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
import java.lang.reflect.Modifier;
import org.chrysalis.test.AssetChecks;

/** Manual loading lets the test catch a deliberate refusal without crashing the app. */
public final class IntegrityProbe extends Activity {
    private static final String TAG = "CHRYSALIS_PROBE";
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        TextView view = new TextView(this);
        boolean reject = getIntent().getBooleanExtra("reject", false);
        try {
            if (!Modifier.isNative(Cases.class.getDeclaredMethod("loop", int.class).getModifiers())) {
                throw new AssertionError("expected native method");
            }
            boolean loaded;
            try {
                System.loadLibrary("chrysalis_native");
                loaded = true;
            } catch (UnsatisfiedLinkError refused) {
                loaded = false;
            }
            if (loaded == reject) throw new AssertionError("unexpected library load result");
            boolean registered;
            try {
                if (Cases.loop(80) != 280) throw new AssertionError("wrong native result");
                registered = true;
            } catch (UnsatisfiedLinkError missing) {
                registered = false;
            }
            if (registered != loaded) throw new AssertionError("registration did not match load result");
            if (loaded) {
                AssetChecks.check(getAssets()::open);
                Log.i("CHRYSALIS_ASSETS", AssetChecks.PASS);
            } else {
                AssetChecks.checkUnavailable(getAssets()::open);
                Log.i("CHRYSALIS_ASSETS", "PASS unavailable after rejection");
            }
            String text = loaded ? "PASS registered and executed" : "PASS rejected before registration";
            Log.i(TAG, text);
            view.setText(text);
        } catch (Throwable error) {
            Log.e(TAG, "FAIL", error);
            view.setText(error.toString());
        }
        setContentView(view);
    }
}
