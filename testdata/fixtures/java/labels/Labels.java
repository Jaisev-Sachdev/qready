package x;

import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.Cipher;

public class Labels {
    void run() throws Exception {
        Signature a = Signature.getInstance("EdDSA");
        Signature b = Signature.getInstance("Ed448");
        Signature c = Signature.getInstance("SHA256withDSA");
        KeyPairGenerator g = KeyPairGenerator.getInstance("ECDH");
        Cipher e = Cipher.getInstance("ECIESwithAES-CBC");
        Cipher f = Cipher.getInstance("ECIES");
        Signature lms = Signature.getInstance("HSS/LMS");
    }
}
