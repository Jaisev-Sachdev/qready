#include <sodium.h>

int seal(unsigned char *c, const unsigned char *m, unsigned long long n,
         const unsigned char *pk) {
    unsigned char epk[crypto_box_PUBLICKEYBYTES], esk[crypto_box_SECRETKEYBYTES];
    crypto_box_keypair(epk, esk);
    return crypto_box_seal(c, m, n, pk);
}

int sign(unsigned char *sig, const unsigned char *m, unsigned long long n,
         const unsigned char *sk) {
    return crypto_sign_detached(sig, NULL, m, n, sk);
}

int symmetric(unsigned char *c, const unsigned char *m, unsigned long long n,
              const unsigned char *nonce, const unsigned char *k) {
    return crypto_secretbox_easy(c, m, n, nonce, k);
}
