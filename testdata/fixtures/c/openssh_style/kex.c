#include "includes.h"
#include "kex.h"
#include "crypto_api.h"

#define KEX_SERVER_KEX \
	"mlkem768x25519-sha256," \
	"sntrup761x25519-sha512," \
	"curve25519-sha256"

static int
mlkem768_keypair(u_char *pk, u_char *sk)
{
	return 0;
}

int
kex_kem_sntrup761x25519_keypair(struct kex *kex)
{
	crypto_kem_sntrup761_keypair(cp, kex->sntrup761_client_key);
	kexc25519_keygen(kex->c25519_client_key, cp);
	crypto_scalarmult_curve25519(pub, key, basepoint);
	return mlkem768_keypair(pk, sk);
}

int
sign(void)
{
	crypto_sign_ed25519(sig, &smlen, m, mlen, sk);
	return crypto_sign_mldsa44_ed25519_sign(sig, m, mlen, sk);
}

/* "mlkem1024nistp384-sha384" in a comment never counts */
static const char *nist_kex = "mlkem768nistp256-sha256,mlkem1024nistp384-sha384";
