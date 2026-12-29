package demo;

class MathBox {
    private int offset;
    private static int count;
    public native int advance(int delta);
    public static native int sum(int n);
    public static native long mix(long x, int n);
    public static native int edges32(int x, int y);
    public static native long edges64(long x, long y);
    public static native double score(float x, double y);
    public static native int increment(int[] a);
    public static native String label();
    public static native String twin();
    public static native int checked(String value, int divisor);
    public static native int explicit(Throwable t) throws Throwable;
    public static native int payload(int i);
    public static native Object objects(int size, Object value);
    public static native int locked(Object lock, int d);
    public static native int nested(Object lock, RuntimeException error);
    public static native int[] filled(int a, int b, int c);
    public static native Object[] filledRange(Object a, Object b, Object c, Object d, Object e, Object f);
}

public class JniProbe {
    private static void checkIntegers(long p, long q) {
        int x = (int)p, y = (int)q;
        int a = (x ^ y) + (x & y);
        int b = (x | y) - (123 - x);
        assert MathBox.edges32(x, y) == ((a * 31) ^ b) + (x - y) + Integer.MIN_VALUE;
        long c = (p ^ q) + (p & q);
        long d = (p | q) - (123L - p);
        assert MathBox.edges64(p, q) == ((c * 31L) ^ d) + (p - q) + Long.MIN_VALUE;
    }
    public static void main(String[] args) throws Throwable {
        if (args.length > 1) {
            try {
                System.load(args[0]);
                throw new AssertionError("tampered package loaded");
            } catch (UnsatisfiedLinkError rejected) {
                try {
                    MathBox.sum(2);
                    throw new AssertionError("registered before verification");
                } catch (UnsatisfiedLinkError unregistered) {
                    System.out.println("JNI_OnLoad rejected " + args[1] + " before registration");
                }
            }
            return;
        }
        System.load(args[0]);
        long[] cases = {0, 1, -1, Long.MIN_VALUE, Long.MAX_VALUE, Integer.MIN_VALUE,
                Integer.MAX_VALUE, 0x5555555555555555L, 0xaaaaaaaaaaaaaaaaL};
        for (long p : cases) for (long q : cases) checkIntegers(p, q);
        java.util.Random random = new java.util.Random(6006);
        for (int i = 0; i < 1024; ++i) checkIntegers(random.nextLong(), random.nextLong());
        Object lock = new Object();
        assert MathBox.locked(lock, 3) == 12 && MathBox.locked(lock, -1) == 17;
        assert MathBox.nested(lock, null) == 4;
        assert MathBox.nested(lock, new IllegalStateException()) == 9;
        try {
            MathBox.locked(null, 1);
            throw new AssertionError("null monitor");
        } catch (NullPointerException expected) { }
        try {
            MathBox.locked(lock, 0);
            throw new AssertionError("expected divide by zero");
        } catch (ArithmeticException expected) { assert !Thread.holdsLock(lock); }
        RuntimeException failure = new IllegalArgumentException();
        synchronized (lock) {
            try {
                MathBox.nested(lock, failure);
                throw new AssertionError("exception swallowed");
            } catch (IllegalArgumentException expected) {
                assert expected == failure && Thread.holdsLock(lock);
            }
        }
        assert !Thread.holdsLock(lock);
        java.util.concurrent.atomic.AtomicBoolean acquired = new java.util.concurrent.atomic.AtomicBoolean();
        Thread worker = new Thread(() -> {
            synchronized (lock) { acquired.set(true); }
        });
        worker.setDaemon(true);
        worker.start();
        worker.join(3000);
        assert acquired.get() && !worker.isAlive() : "monitor leaked";
        assert java.util.Arrays.equals(MathBox.filled(7, -9, 10), new int[]{10,7,-9});
        Object[] actual = MathBox.filledRange(lock, failure, null, lock, null, failure);
        assert java.util.Arrays.equals(actual, new Object[]{lock,failure,null,lock,null,failure});
        MathBox instance = new MathBox();
        assert instance.advance(-17) == 17 && instance.advance(3) == 20;
        assert MathBox.sum(100) == 5050 && MathBox.sum(-1) == 0;
        for (int n = -100; n <= 100; ++n) {
            long x = -904200123456789L;
            assert MathBox.mix(x,n) == ((x >> n) ^ (x << n)) + (x >>> n);
        }
        assert MathBox.score(2.5f,1.5) == 3.5;
        int[] array = {4, 0, 0};
        assert MathBox.increment(array) == 8;
        assert MathBox.increment(array) == 17 && array[0] == 6;
        assert MathBox.label() == "Chrysalis_Literal_\u91d1\u8327\0\ud83e\udd8b";
        assert MathBox.twin() == MathBox.label();
        assert MathBox.checked("72", 4) == 18;
        assert MathBox.checked("bad", 0) == -10;
        assert MathBox.checked("1", 0) == -20;
        assert MathBox.explicit(new IllegalStateException()) == 17;
        assert MathBox.explicit(null) == 9;
        Throwable original = new IllegalArgumentException();
        try {
            MathBox.explicit(original);
            throw new AssertionError("swallowed exception");
        } catch (IllegalArgumentException e) {
            assert e == original;
        }
        assert MathBox.payload(2) == -128 && MathBox.payload(9) == 90001;
        assert MathBox.payload(-1) == -900 && MathBox.payload(12) == -900;
        String val = "chrysalis";
        assert MathBox.objects(1, val) == val;
        assert MathBox.objects(2, null) == null;
        try {
            MathBox.objects(-1, val);
            throw new AssertionError("negative array size");
        } catch (NegativeArraySizeException expected) {
            System.out.println("JVM invoked 17 D8-compiled methods, 1105 integer pairs, monitors and filled arrays passed");
        }
    }
}
