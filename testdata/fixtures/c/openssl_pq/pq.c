#include <openssl/ssl.h>
#include <openssl/evp.h>

int hybrid(SSL_CTX *ctx) {
    return SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
}

EVP_PKEY *kem_key(void) {
    return EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
}

EVP_PKEY_CTX *sig_ctx(OSSL_LIB_CTX *lib) {
    return EVP_PKEY_CTX_new_from_name(lib, "ML-DSA-65", NULL);
}

EVP_PKEY_CTX *slh(OSSL_LIB_CTX *lib) {
    return EVP_PKEY_CTX_new_from_name(lib, "SLH-DSA-SHA2-128s", NULL);
}
