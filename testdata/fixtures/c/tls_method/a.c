#include <openssl/ssl.h>

SSL_CTX *legacy_client(void) {
    return SSL_CTX_new(TLSv1_2_client_method());
}

SSL_CTX *legacy_server(void) {
    return SSL_CTX_new(TLSv1_server_method());
}

SSL_CTX *modern(void) {
    /* version-flexible: negotiates TLS 1.3 */
    return SSL_CTX_new(TLS_client_method());
}
