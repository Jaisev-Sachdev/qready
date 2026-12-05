#include <openssl/rsa.h>
/*
 * A long block comment.
 * It spans several lines so line numbers after it
 * must still be exact.
 * RSA_generate_key_ex(r, 1024, e, NULL); <- inside the comment
 */



int f(RSA *r, BIGNUM *e) { /* inline */ return RSA_generate_key_ex(r, 3072, e, NULL); }
