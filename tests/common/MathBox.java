package demo;

import org.chrysalis.annotations.ChrysalisNative;
import org.chrysalis.annotations.ChrysalisSkip;
import org.chrysalis.annotations.ChrysalisVmp;

public class MathBox {
    private int offset;
    private static int count;
    @ChrysalisNative public int advance(int delta) {
        offset += Math.abs(delta);
        return offset;
    }
    @ChrysalisVmp public static int sum(int n) {
        int total = 0;
        for (int i = 1; i <= n; i++) total += i;
        return total;
    }
    public static long mix(long x, int n) {
        return ((x >> n) ^ (x << n)) + (x >>> n);
    }
    public static int edges32(int x, int y) {
        int a = (x ^ y) + (x & y);
        int b = (x | y) - (123 - x);
        return ((a * 31) ^ b) + (x - y) + Integer.MIN_VALUE;
    }
    public static long edges64(long x, long y) {
        long a = (x ^ y) + (x & y);
        long b = (x | y) - (123L - x);
        return ((a * 31L) ^ b) + (x - y) + Long.MIN_VALUE;
    }
    public static double score(float x, double y) {
        return x * y - 0.25;
    }
    public static int increment(int[] a) {
        return count += ++a[0] + a.length;
    }
    @ChrysalisVmp public static String label() {
        return "Chrysalis_Literal_\u91d1\u8327\0\ud83e\udd8b";
    }
    @ChrysalisNative public static String twin() {
        return "Chrysalis_Literal_\u91d1\u8327\0\ud83e\udd8b";
    }
    @ChrysalisSkip @ChrysalisVmp public static int skip() {
        return 99;
    }
    public static int checked(String value, int divisor) {
        try {
            return Integer.parseInt(value) / divisor;
        } catch (NumberFormatException e) {
            return -10;
        } catch (ArithmeticException e) {
            return -20;
        }
    }
    public static int explicit(Throwable t) throws Throwable {
        try {
            throw t;
        } catch (IllegalStateException e) {
            return e == t ? 17 : -17;
        } catch (NullPointerException e) {
            return 9;
        }
    }
    public static int payload(int i) {
        int[] values = { 8, 9, -128, 255, 12, -7, 300, 29, 61, 90001, 17, -4 };
        try {
            return values[i];
        } catch (ArrayIndexOutOfBoundsException e) {
            return -900;
        }
    }
    public static Object objects(int size, Object element) {
        Object[] values = new Object[size];
        values[0] = element;
        return values[0] instanceof String ? values[0] : null;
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
}
