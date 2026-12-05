#include <openssl/evp.h>

/* Naming a key type is not using it: a switch that maps types to names
 * must not produce findings. Only key-creating calls count. */
const char *key_type_name(const EVP_PKEY *pkey) {
    switch (EVP_PKEY_get_base_id(pkey)) {
    case EVP_PKEY_RSA:     return "RSA";
    case EVP_PKEY_RSA_PSS: return "RSA-PSS";
    case EVP_PKEY_EC:      return "EC";
    case EVP_PKEY_ED25519: return "Ed25519";
    case EVP_PKEY_X25519:  return "X25519";
    case EVP_PKEY_DH:      return "DH";
    case EVP_PKEY_DSA:     return "DSA";
    default:               return "unknown";
    }
}

int is_rsa(const EVP_PKEY *pkey) {
    return EVP_PKEY_is_a(pkey, "RSA") || EVP_PKEY_get_id(pkey) == EVP_PKEY_RSA;
}

EVP_PKEY_CTX *x25519_ctx(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
}

EVP_PKEY *ed25519_from_raw(const unsigned char *k) {
    return EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, k, 32);
}
