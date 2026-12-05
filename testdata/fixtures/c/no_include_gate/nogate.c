#include <stdio.h>
#include "mycrypto.h"

int f(void *r, void *e) {
    return RSA_generate_key_ex(r, 2048, e, 0);
}

int g(void *k) {
    return ECDSA_sign(0, 0, 0, 0, 0, k);
}
