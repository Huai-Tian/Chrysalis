import chrysalis.ChryArchive;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.spec.SecretKeySpec;

public class ReadChry {
    public static void main(String[] args) throws Exception {
        byte[] data = Files.readAllBytes(Paths.get("bodies.bin"));
        byte[] bytes = new byte[32];
        Arrays.fill(bytes, (byte)0x42);
        SecretKeySpec key = new SecretKeySpec(bytes, "AES");
        try (ChryArchive a = new ChryArchive(data, key)) {
            byte[] expected = Files.readAllBytes(Paths.get("item.bin"));
            if (!Arrays.equals(expected, a.body(1, Integer.parseInt(args[0]))))
                throw new AssertionError("Incorrect extracted item");
        }
        data[24] ^= 1;
        try {
            new ChryArchive(data, key);
            throw new AssertionError("Modified index was accepted");
        } catch (AEADBadTagException expected) {
            System.out.println("Java GCM reader verified the Rust archive and rejected a changed index");
        }
    }
}
