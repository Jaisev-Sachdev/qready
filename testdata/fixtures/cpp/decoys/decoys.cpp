#include <botan/rsa.h>
#include <botan/pubkey.h>
#include <iostream>
#include <stdexcept>

// Botan is included, but these lines only talk about keys.
void report() {
    std::cout << "Botan::RSA_PrivateKey rsa(rng, 3072);" << std::endl;
    throw std::runtime_error("Botan::PK_Signer signer(rsa, rng, \"EMSA4(SHA-256)\") failed");
}

auto help = R"(usage:
  Botan::X25519_PrivateKey x(rng);
  Botan::PK_Encryptor_EME enc(rsa, rng, "OAEP(SHA-256)");
)";

#if 0
void legacy(Botan::RandomNumberGenerator& rng) { Botan::RSA_PrivateKey old(rng, 1024); }
#endif
