package android.content.pm;

public final class Signature {
    private final byte[] cert;
    public Signature(byte[] cert) { this.cert = cert; }
    public byte[] toByteArray() { return cert.clone(); }
}
