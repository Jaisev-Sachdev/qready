#include <openssl/rsa.h>
#define PROG_HDR "tool: "
#define R "\x1b[31m"
static void usage(void) { puts(PROG_HDR"(c) 2024 example"); }
static void red(void) { puts(R"(error)"); }
int enc(RSA *r) { return RSA_public_encrypt(1, 0, 0, r, RSA_PKCS1_OAEP_PADDING); }
