package demo;

import java.security.KeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;
import org.bouncycastle.pqc.crypto.crystals.kyber.KyberKeyPairGenerator;

// Regression: Bouncy Castle ML-KEM / ML-DSA classes must never be classical.
public class Pq {
    void run() throws Exception {
        MLKEMKeyPairGenerator g = new MLKEMKeyPairGenerator();
        MLDSASigner s = new MLDSASigner();
        KeyPairGenerator k = KeyPairGenerator.getInstance("ML-KEM-768", "BC");
        KyberKeyPairGenerator old = new KyberKeyPairGenerator();
    }
}
