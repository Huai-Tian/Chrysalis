package chrysalis;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Platform JCA reader for CHRY v1. Key ownership stays with the calling application. */
public final class ChryArchive implements AutoCloseable {
    private final Map<Long, int[]> index = new HashMap<>();
    private final byte[] plain;

    private static long id(int dex, int method) {
        return ((long)dex << 32) | (method & 0xffffffffL);
    }

    public ChryArchive(byte[] input, SecretKey key) throws GeneralSecurityException {
        if (input == null || key == null) throw new GeneralSecurityException("Missing CHRY data or key");
        byte[] data = input.clone();
        ByteBuffer b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        if (data.length < 40 || b.getInt(0) != 0x59524843 || b.getInt(4) != 0x00180001)
            throw new GeneralSecurityException("Invalid CHRY header");
        int count = b.getInt(8);
        if (count < 0 || count > (data.length - 40) / 40)
            throw new GeneralSecurityException("Invalid CHRY count");
        int aad = 24 + count * 24;
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, data, 12, 12));
        cipher.updateAAD(data, 0, aad);
        plain = cipher.doFinal(data, aad, data.length - aad);
        try {
            validate(b, data, aad);
        } catch (GeneralSecurityException invalid) {
            close();
            throw invalid;
        }
    }

    private void validate(ByteBuffer b, byte[] data, int aad) throws GeneralSecurityException {
        int cursor = 0;
        for (int p = 24; p < aad; p += 24) {
            long id = id(b.getInt(p), b.getInt(p+4));
            int size = b.getInt(p+12);
            if (cursor != b.getInt(p+8) || size < 16 || size > plain.length - cursor ||
                    index.put(id, new int[]{cursor, size}) != null)
                throw new GeneralSecurityException("Invalid CHRY index");
            for (int i = 0; i < 8; i++)
                if (plain[cursor+i] != data[p+16+i])
                    throw new GeneralSecurityException("Invalid code item shape");
            cursor += size;
        }
        if (cursor != plain.length) throw new GeneralSecurityException("Trailing CHRY data");
    }

    public synchronized byte[] body(int dex, int method) {
        int[] item = index.get(id(dex, method));
        if (item == null) throw new IllegalArgumentException("No such method");
        return Arrays.copyOfRange(plain, item[0], item[0] + item[1]);
    }

    @Override public synchronized void close() {
        Arrays.fill(plain, (byte)0);
        index.clear();
    }
}
