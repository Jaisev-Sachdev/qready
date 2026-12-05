package demo;

import com.example.Signature;

/** Javadoc: KeyPairGenerator.getInstance("RSA") makes a classical key. */
public class Neg {
    // KeyPairGenerator.getInstance("EC");
    String s = "Signature.getInstance(\"SHA256withRSA\")";

    void run() {
        Signature.getInstance("SHA256withRSA"); // not java.security.Signature
        String rsa = "RSA";
    }
}
