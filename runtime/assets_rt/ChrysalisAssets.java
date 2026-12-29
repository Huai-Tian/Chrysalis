package org.chrysalis.assets;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Reads authenticated assets after the application loads chrysalis_native. */
public final class ChrysalisAssets {
    private static final byte[] MAGIC = {'C','H','R','A',1,0,0,0};
    private ChrysalisAssets() {}

    @FunctionalInterface public interface Source {
        InputStream open(String path) throws IOException;
    }

    private static native SecretKeySpec nativeKey();

    private static void checkPath(String path) throws IOException {
        if (path == null || path.isEmpty() || path.length() > 65535 || path.indexOf('\\') >= 0
                || path.indexOf(':') >= 0 || !StandardCharsets.UTF_8.newEncoder().canEncode(path))
            throw new IOException("Invalid asset path");
        for (int i = 0; i < path.length(); ++i)
            if (Character.isISOControl(path.charAt(i))) throw new IOException("Invalid asset path");
        for (String part : path.split("/", -1))
            if (part.isEmpty() || part.equals(".") || part.equals(".."))
                throw new IOException("Invalid asset path");
    }

    /** Use an AssetManager-relative path, e.g. open(getAssets()::open, "models/a.bin"). */
    public static InputStream open(Source source, String path) throws IOException {
        checkPath(path);
        if (source == null) throw new IOException("Missing asset source");
        try (InputStream input = source.open(path)) {
            return decrypt(input, path);
        }
    }

    /** The caller owns the input stream. No plaintext is returned before tag verification. */
    public static InputStream open(InputStream input, String path) throws IOException {
        checkPath(path);
        return decrypt(input, path);
    }

    private static InputStream decrypt(InputStream input, String path) throws IOException {
        if (input == null) throw new IOException("Missing asset stream");
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] block = new byte[8192];
        for (int n; (n = input.read(block)) != -1; ) {
            if (n <= 0 || n > block.length || buffer.size() > 512 * 1024 * 1024 - n)
                throw new IOException("Invalid asset stream or size");
            buffer.write(block, 0, n);
        }
        byte[] data = buffer.toByteArray();
        if (data.length < 36) throw new IOException("Truncated Chrysalis asset");
        for (int i = 0; i < MAGIC.length; ++i) {
            if (data[i] != MAGIC[i]) throw new IOException("Invalid Chrysalis asset header");
        }
        try {
            Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
            aes.init(Cipher.DECRYPT_MODE, nativeKey(), new GCMParameterSpec(128, data, 8, 12));
            aes.updateAAD(MAGIC);
            aes.updateAAD(("assets/" + path).getBytes(StandardCharsets.UTF_8));
            return new ByteArrayInputStream(aes.doFinal(data, 20, data.length - 20));
        } catch (GeneralSecurityException e) {
            throw new IOException("Chrysalis asset authentication failed", e);
        }
    }
}
