#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/ecc.h>

int keys(RsaKey *rsa, ecc_key *ecc, WC_RNG *rng) {
    int ret = wc_MakeRsaKey(rsa, 2048, WC_RSA_EXPONENT, rng);
    if (ret == 0) ret = wc_ecc_make_key(rng, 32, ecc);
    return ret;
}

int pq(MlKemKey *k, WC_RNG *rng) {
    return wc_MlKemKey_MakeKey(k, rng);
}
