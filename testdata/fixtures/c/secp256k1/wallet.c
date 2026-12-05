#include <secp256k1.h>
#include <secp256k1_schnorrsig.h>
#include <secp256k1_ecdh.h>

int sign_tx(const secp256k1_context *ctx, secp256k1_ecdsa_signature *sig,
            const unsigned char *msg32, const unsigned char *seckey) {
    return secp256k1_ecdsa_sign(ctx, sig, msg32, seckey, NULL, NULL);
}

int taproot(const secp256k1_context *ctx, unsigned char *sig64,
            const unsigned char *msg32, const secp256k1_keypair *kp) {
    return secp256k1_schnorrsig_sign32(ctx, sig64, msg32, kp, NULL);
}

int shared(const secp256k1_context *ctx, unsigned char *out,
           const secp256k1_pubkey *pub, const unsigned char *sk) {
    return secp256k1_ecdh(ctx, out, pub, sk, NULL, NULL);
}
