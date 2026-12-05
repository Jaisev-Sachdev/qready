#include <openssl/rsa.h>
#define LOG(x) /* RSA_public_encrypt( */ \
    do_log(x)

// old code, disabled: \
RSA_generate_key_ex(r, 1024, e, NULL);

int f(void) {
  return 0; // TODO: drop the RSA fallback once ML-KEM is everywhere \
  RSA_public_encrypt(len, in, out, rsa, RSA_PKCS1_OAEP_PADDING);
}

int g(RSA *r) { return RSA_public_encrypt(1, 0, 0, r, RSA_PKCS1_OAEP_PADDING); } // live
