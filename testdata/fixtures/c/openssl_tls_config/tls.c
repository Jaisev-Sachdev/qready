#include <openssl/ssl.h>

int configure(SSL_CTX *ctx) {
    /* pin classical groups only */
    if (!SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384"))
        return 0;
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_TLSv1_3);
    return 1;
}

int keep_default(SSL *s) {
    return SSL_set1_groups_list(s, "auto");
}
