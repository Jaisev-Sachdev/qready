package x;

import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.Cipher;

// Constant propagation is scope-aware: a local in one method never supplies
// the value for a same-named local in another, fields are visible in every
// method unless shadowed, and a variable assigned after its declaration is
// not resolved.
public class Crypto {
    private static final String SIG_ALG = "SHA256withECDSA";
    private String mode = "RSA";

    Crypto(boolean modern) {
        if (modern) {
            this.mode = "ML-KEM";
        }
    }

    byte[] encryptRsa(byte[] data) throws Exception {
        String transformation = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
        Cipher c = Cipher.getInstance(transformation);
        return c.doFinal(data);
    }

    byte[] encryptAes(byte[] data) throws Exception {
        String transformation = "AES/GCM/NoPadding";
        Cipher c = Cipher.getInstance(transformation);
        return c.doFinal(data);
    }

    void sign() throws Exception {
        Signature s = Signature.getInstance(SIG_ALG);
    }

    void shadowedByParameter(String SIG_ALG) throws Exception {
        Signature s = Signature.getInstance(SIG_ALG);
    }

    void reassigned(boolean pq) throws Exception {
        String alg = "RSA";
        if (pq) {
            alg = "ML-DSA";
        }
        KeyPairGenerator g = KeyPairGenerator.getInstance(alg);
    }

    void fieldWrittenInConstructor() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(mode);
    }

    void lambdas() {
        Runnable r = () -> {
            String t = "RSA";
            try {
                Cipher.getInstance(t);
            } catch (Exception e) {
            }
        };
        java.util.function.Consumer<String> k = t -> {
            try {
                Cipher.getInstance(t);
            } catch (Exception e) {
            }
        };
    }
}
