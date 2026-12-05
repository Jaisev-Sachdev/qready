#include <openssl/ecdsa.h>
#include <string>

static const std::string kDoc = R"doc(
  Example: ECDSA_sign(0, d, n, s, l, k);
  // this is not a comment, and "quotes" are fine here
)doc";

int sign(EC_KEY *k, const unsigned char *d, int n, unsigned char *s, unsigned int *l) {
    return ECDSA_sign(0, d, n, s, l, k);
}
