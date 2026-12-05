#include <openssl/rsa.h>
#include <cstdint>

constexpr std::uint64_t kMillion = 1'000'000;
constexpr std::uint32_t kMask = 0xFF'FF'00'00;

int make(RSA *r, BIGNUM *e) {
    // the separators above must not open a char literal that swallows this:
    return RSA_generate_key_ex(r, 4'096, e, nullptr);
}
