package demo;

import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;

public class Crypto {
    private static final String ALG = "RSA";

    void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(ALG);
        Signature s = Signature.getInstance("SHA256withECDSA");
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        Object a = SignatureAlgorithm.RS256;
        Object b = Jwts.SIG.ES256;
        KeyPairGenerator ed = java.security.KeyPairGenerator.getInstance("Ed25519");
    }
}
