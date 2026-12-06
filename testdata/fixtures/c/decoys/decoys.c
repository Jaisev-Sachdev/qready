#include <stdio.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>

#if 0
static int old_rsa(RSA *r, BIGNUM *e) { return RSA_generate_key_ex(r, 2048, e, NULL); }
#endif

#if 1
static int ok(void) { return 0; }
#else
static int legacy(EC_KEY *k) { return ECDSA_sign(0, 0, 0, 0, 0, k); }
#endif

#if 0 /* kept for reference */
#  ifdef HAVE_X25519
static EVP_PKEY_CTX *x(void) { return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL); }
#  endif
#endif

static void log_it(void) {
    printf("RSA_generate_key_ex(r, 2048, e, NULL) failed\n");
    fprintf(stderr, "ECDSA_sign(0, d, n, s, l, k): %s\n", "bad");
}
#define ERR_MSG "EC_KEY_new_by_curve_name(NID_X9_62_prime256v1) returned NULL"
