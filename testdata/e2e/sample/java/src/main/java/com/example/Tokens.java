package com.example;

import java.security.KeyPairGenerator;
import java.security.Signature;

public class Tokens {
    public static byte[] sign(byte[] data, java.security.PrivateKey k) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(k);
        s.update(data);
        return s.sign();
    }

    public static java.security.KeyPair keys() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }
}
