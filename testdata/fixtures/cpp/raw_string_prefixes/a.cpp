#include <openssl/rsa.h>
// Prefixed raw strings hide their contents, including quotes.
const char *a = u8R"x(say "hi" RSA_public_encrypt(1, 0, 0, r, 0); )x";
const wchar_t *b = LR"(" RSA_generate_key_ex(r, 1024, e, NULL); ")";
// A macro glued to a string is not a raw-string prefix.
#define HDR "v1 "
const char *c = HDR"(c) 2024";
int enc(RSA *r) { return RSA_public_encrypt(1, 0, 0, r, RSA_PKCS1_OAEP_PADDING); }
