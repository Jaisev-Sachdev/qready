/* The OpenSSL include is disabled, so the gate stays closed: this file
 * defines its own function of the same name. */
#if 0
#include <openssl/rsa.h>
#endif

int RSA_generate_key_ex(void *r, int bits, void *e, void *cb);

int make(void) { return RSA_generate_key_ex(0, 2048, 0, 0); }
