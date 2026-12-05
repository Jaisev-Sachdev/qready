#include <openssl/rsa.h>
#include <openssl/ssl.h>

/*
 * RSA_generate_key_ex(r, 2048, e, NULL) used to live here.
 * ECDSA_sign(0, d, n, s, l, k);
 */
// SSL_CTX_set1_groups_list(ctx, "P-256");

static const char *help = "call RSA_generate_key_ex( to make a key";
static const char *doc = "ECDSA_sign(0, d, n, s, l, k) // not code";
int my_RSA_generate_key_ex_calls;
int EVP_PKEY_RSAX = 3;
int ECDSA_signature_count;
#define NOTE_X25519 "X25519 is mentioned only in a string"
