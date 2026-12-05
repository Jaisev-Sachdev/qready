#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>

/* Classical RSA key generation (deprecated API, still common). */
static int make_rsa(RSA *r, BIGNUM *e) {
    return RSA_generate_key_ex(r, 2048, e, NULL);
}

static EC_KEY *make_ec(void) {
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY_generate_key(k);
    return k;
}

static int sign(EC_KEY *k, const unsigned char *d, int n, unsigned char *s, unsigned int *l) {
    return ECDSA_sign(0, d, n, s, l, k);
}

static EVP_PKEY_CTX *x25519_ctx(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
}

static int wrap(EVP_PKEY_CTX *c, unsigned char *out, size_t *ol, const unsigned char *in, size_t il) {
    return RSA_public_encrypt((int)il, in, out, NULL, RSA_PKCS1_OAEP_PADDING);
}

static EVP_PKEY *ed(void) {
    return EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
}
