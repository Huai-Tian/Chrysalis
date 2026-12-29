package org.chrysalis.selftest;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.webkit.WebView;
import android.widget.TextView;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import org.chrysalis.annotations.ChrysalisNative;
import org.chrysalis.annotations.ChrysalisSkip;
import org.chrysalis.annotations.ChrysalisVmp;
import org.chrysalis.test.AssetChecks;

final class Cases {
    int total;
    @ChrysalisNative static int loop(int n) {
        int sum = 0;
        for (int i = 0; i < n; i++) sum += (i ^ 3) & 7;
        return sum;
    }
    int advance(int delta) {
        total += Math.abs(delta);
        return total;
    }
    @ChrysalisVmp static int dense(int key) {
        switch (key) {
            case -1: return 11;
            case 0: return 30;
            case 1: return 21;
            case 2: return -9;
            case 3: return 7;
            case 4: return 19;
            case 5: return 2;
            case 6: return -8;
            case 7: return 38;
            case 8: return -15;
            case 9: return 9;
            case 10: return 55;
            case 11: return 68;
            case 12: return 79;
            default: return 5;
        }
    }
    static int sparse(int key) {
        switch (key) {
            case -900: return 42;
            case 60: return -1;
            case 90000: return 7;
            case -1000000: return 8;
            case -75000: return 10;
            case 56000: return 2;
            case 260000: return 13;
            case 450000: return 15;
            case 830000: return 4;
            case 1600000: return 12;
            case 3000000: return -11;
            case 5800000: return 25;
            case 7900000: return 45;
            default: return 20;
        }
    }
    static int arrays(int index) {
        int[] a = {12, 18, 115, 27, 13, -120, 71, 109, 8, -4, 70000, 31};
        int[] b = new int[index+1];
        b[index] = a[index] + a.length;
        return b[index];
    }
    static int typedThrow(Throwable problem) throws Throwable {
        try {
            throw problem;
        } catch (ArithmeticException e) {
            return e == problem ? 23 : -1;
        }
    }
    static int parse(String value) {
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return -15;
        }
    }
    static int divide(int x, int y) {
        try {
            return x / y;
        } catch (ArithmeticException e) {
            return -31;
        }
    }
    static boolean isString(Object candidate) {
        return candidate instanceof String;
    }
    @ChrysalisNative static String directText() {
        return "Chrysalis_Self_\u91d1\u8327\0\ud83e\udd8b";
    }
    @ChrysalisVmp static String vmText() {
        return "Chrysalis_Self_\u91d1\u8327\0\ud83e\udd8b";
    }
    public static int locked(Object lock, int d) {
        synchronized (lock) {
            if (d < 0) return 17;
            return 36 / d;
        }
    }
    public static int nested(Object lock, RuntimeException error) {
        synchronized (lock) {
            synchronized (lock) {
                try {
                    if (error != null) throw error;
                    return Thread.holdsLock(lock) ? 4 : -1;
                } catch (IllegalStateException caught) {
                    return Thread.holdsLock(lock) ? 9 : 0;
                }
            }
        }
    }
    public static int[] filled(int a, int b, int c) {
        return new int[]{c, a, b};
    }
    public static Object[] filledRange(Object a, Object b, Object c, Object d, Object e, Object f) {
        return new Object[]{a,b,c,d,e,f};
    }
    @ChrysalisSkip @ChrysalisVmp static int remainDex() {
        return 123;
    }
}

public final class TestActivity extends Activity {
    private static final String TAG = "CHRYSALIS_SELFTEST";
    private WebView offlinePage;

    @Override protected void onDestroy() {
        if (offlinePage != null) offlinePage.destroy();
        super.onDestroy();
    }

    private static void require(boolean value, String method) {
        if (!value) throw new AssertionError(method);
    }
    private static void runAll() throws Throwable {
        Method[] methods = Cases.class.getDeclaredMethods();
        require(methods.length == 16, "method count");
        for (Method m : methods) {
            boolean expected = !m.getName().equals("remainDex");
            require(Modifier.isNative(m.getModifiers()) == expected, m.getName());
        }
        Object lock = new Object();
        require(Cases.locked(lock, 3) == 12 && Cases.locked(lock, -1) == 17, "synchronized return");
        try {
            Cases.locked(lock, 0);
            throw new AssertionError("synchronized throw");
        } catch (ArithmeticException expected) {
            require(!Thread.holdsLock(lock), "synchronized unlock");
        }
        require(Cases.nested(lock, null) == 4 && Cases.nested(lock, new IllegalStateException()) == 9,
                "synchronized catch");
        RuntimeException problem = new IllegalArgumentException();
        try {
            Cases.nested(lock, problem);
            throw new AssertionError("nested throw");
        } catch (IllegalArgumentException expected) {
            require(expected == problem && !Thread.holdsLock(lock), "nested unlock");
        }
        require(java.util.Arrays.equals(Cases.filled(8, -1, 7), new int[]{7, 8, -1}), "filled");
        require(java.util.Arrays.equals(Cases.filledRange(lock, null, problem, lock, "x", null),
                new Object[]{lock, null, problem, lock, "x", null}), "filled range");
        require(Cases.remainDex() == 123, "skip");
        require(Cases.directText() == "Chrysalis_Self_\u91d1\u8327\0\ud83e\udd8b", "string");
        require(Cases.vmText() == Cases.directText(), "intern");
        require(Cases.loop(80) == 280 && Cases.loop(-1) == 0, "loop");
        Cases c = new Cases();
        require(c.advance(-32) == 32 && c.advance(10) == 42, "fields");
        require(Cases.dense(-1) == 11 && Cases.dense(2) == -9 && Cases.dense(13) == 5, "dense");
        require(Cases.sparse(-900) == 42 && Cases.sparse(90000) == 7 && Cases.sparse(8) == 20, "sparse");
        require(Cases.arrays(5) == -108 && Cases.arrays(10) == 70012, "array");
        require(Cases.isString("a") && !Cases.isString(null) && !Cases.isString(c), "instance-of");
        require(Cases.parse("42") == 42 && Cases.parse("not a number") == -15, "invoke catch");
        require(Cases.divide(14, 2) == 7 && Cases.divide(14, 0) == -31, "arithmetic catch");
        require(Cases.typedThrow(new ArithmeticException()) == 23, "throw");
        Throwable t = new IllegalStateException();
        try {
            Cases.typedThrow(t);
            throw new AssertionError("uncaught throwable was swallowed");
        } catch (IllegalStateException e) {
            require(e == t, "uncaught throwable changed");
        }
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            setContentView(R.layout.result_screen);
            TextView title = findViewById(R.id.title);
            TextView details = findViewById(R.id.details);
            TextView status = findViewById(R.id.status);
            require(title.getText().toString().equals("Chrysalis v1.0.0"), "layout title");
            require(details.getText() instanceof android.text.Spanned, "styled string");
            require(status.getBackground() != null, "drawable");
            require(getResources().getIdentifier("lookup_token", "string", getPackageName()) == R.string.lookup_token,
                    "literal resource lookup");
            String external = String.join("_", "external", "badge");
            require(getResources().getIdentifier(external, "string", getPackageName()) == R.string.external_badge,
                    "external resource lookup");
            runAll();
            AssetChecks.check(getAssets()::open);
            Log.i("CHRYSALIS_ASSETS", AssetChecks.PASS);
            WebAssetsProbe.run(getAssets());
            Log.i(TAG, "PASS WebView HTML, JS, no-store and rejected requests");
            Log.i(TAG, "PASS 15 native methods and 1 skipped method");
            offlinePage = WebAssetsProbe.render(this, () -> {
                status.setText(R.string.checks_passed);
                Log.i(TAG, "PASS offline WebView executed encrypted app.js");
            });
            Log.i(TAG, "PASS XML layout, drawable, styled text and name lookups");
        } catch (Throwable e) {
            Log.e(TAG, "FAIL", e);
            TextView failure = new TextView(this);
            failure.setText(e.toString());
            setContentView(failure);
        }
    }
}
