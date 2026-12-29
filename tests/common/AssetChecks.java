package org.chrysalis.test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import org.chrysalis.assets.ChrysalisAssets;

/** The host JVM and both Android fixtures use identical assertions and binary inputs. */
public final class AssetChecks {
    public static final String FILE = "asset-check/payload.bin";
    public static final String PASS = "PASS 65809 bytes, empty asset, tamper and wrong path rejected";

    static void reject(byte[] bytes, String path) throws IOException {
        try (InputStream ignored = ChrysalisAssets.open(new ByteArrayInputStream(bytes), path)) {
            throw new AssertionError("unauthenticated plaintext was returned");
        } catch (IOException expected) {
            if (!expected.getMessage().contains("authentication failed")) throw expected;
        }
    }

    public static void check(ChrysalisAssets.Source source) throws IOException {
        for (String path : new String[]{null, "", "..", "/x", "x/../a", "x//a", "a\\b", "a\0b", new String(new char[]{(char)0xd800})}) {
            try {
                ChrysalisAssets.open(name -> { throw new AssertionError("invalid path reached source"); }, path);
                throw new AssertionError("invalid asset path was accepted");
            } catch (IOException expected) { /* rejected before opening */ }
        }
        InputStream stalled = new InputStream() {
            public int read() { return -1; }
            public int read(byte[] bytes) { return 0; }
        };
        try {
            ChrysalisAssets.open(stalled, FILE);
            throw new AssertionError("a stalled stream must fail");
        } catch (IOException expected) { /* no infinite read loop */ }
        try (InputStream stream = ChrysalisAssets.open(source, FILE)) {
            for (int i = 0; i < 65809; i++) {
                if (stream.read() != ((i * 31 + (i >>> 8)) & 255)) {
                    throw new AssertionError("wrong byte at " + i);
                }
            }
            if (stream.read() != -1) throw new AssertionError("trailing bytes");
        }
        try (InputStream empty = ChrysalisAssets.open(source, "asset-check/empty.bin")) {
            if (empty.read() != -1) throw new AssertionError("expected empty asset");
        }
        byte[] data;
        try (InputStream input = source.open(FILE)) {
            data = input.readAllBytes();
        }
        if (data.length != 65809 + 36) throw new AssertionError("unexpected ciphertext size");
        reject(data, FILE + ".other");
        data[33] ^= 1;
        reject(data, FILE);
    }

    public static void checkUnavailable(ChrysalisAssets.Source source) throws IOException {
        try (InputStream ignored = ChrysalisAssets.open(source, FILE)) {
            throw new AssertionError("read succeeded after rejected library load");
        } catch (UnsatisfiedLinkError | SecurityException refused) {
            // JNI was unavailable or its initialization guard explicitly refused access.
        }
    }
}
