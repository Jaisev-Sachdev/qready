#include <gcrypt.h>

/* GnuPG-style libgcrypt use: the S-expression names the algorithm. */
static gcry_error_t gen_rsa(gcry_sexp_t *key) {
    gcry_sexp_t parms;
    gcry_sexp_build(&parms, NULL, "(genkey (rsa (nbits 4:3072)))");
    return gcry_pk_genkey(key, parms);
}

static gcry_error_t gen_ed25519(gcry_sexp_t *key, gcry_sexp_t parms) {
    gcry_sexp_new(&parms, "(genkey (ecc (curve Ed25519)(flags eddsa)))", 0, 1);
    return gcry_pk_genkey(key, parms);
}

static const char cv_spec[] = "(genkey(ecc(curve cv25519)(flags djb-tweak comp)))";
static const char nist_spec[] = "(genkey (ecc (curve \"NIST P-256\")))";

static gcry_error_t sign(gcry_sexp_t *sig, gcry_sexp_t data, gcry_sexp_t skey) {
    return gcry_pk_sign(sig, data, skey);
}

static gcry_error_t wrap(gcry_sexp_t *ct, gcry_sexp_t data, gcry_sexp_t pkey) {
    return gcry_pk_encrypt(ct, data, pkey);
}

static void kem(void *pk, void *sk) {
    gcry_kem_keypair(GCRY_KEM_MLKEM768, pk, 1184, sk, 2400);
}

/* A message mentioning "(genkey (rsa" in a comment is not code. */
static const char *help = "use --algo to pick rsa or ed25519";
