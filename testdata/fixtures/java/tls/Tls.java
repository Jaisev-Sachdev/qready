package demo;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

public class Tls {
    void run(SSLParameters params) throws Exception {
        params.setNamedGroups(new String[]{"secp256r1", "x25519"});
        System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519");
        SSLContext ctx = SSLContext.getInstance("TLSv1.2");
    }
}
