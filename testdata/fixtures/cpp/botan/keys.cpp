#include <botan/auto_rng.h>
#include <botan/rsa.h>
#include <botan/ed25519.h>
#include <botan/x25519.h>
#include <botan/ml_kem.h>
#include <botan/pubkey.h>
#include <memory>

// KeePassXC-style Botan use: keys are matched where they are constructed.
void keys(Botan::RandomNumberGenerator& rng) {
    Botan::RSA_PrivateKey rsa(rng, 3072);
    auto ed = std::make_unique<Botan::Ed25519_PrivateKey>(rng);
    Botan::X25519_PrivateKey x(rng);
    Botan::ML_KEM_PrivateKey kem(rng, Botan::ML_KEM_Mode::ML_KEM_768);
    Botan::PK_Signer signer(rsa, rng, "EMSA4(SHA-256)");
    Botan::PK_Encryptor_EME enc(rsa, rng, "OAEP(SHA-256)");
}

// Naming a key type (parameters, casts, pointers) is not constructing one.
bool is_rsa(const Botan::Private_Key& k) {
    return dynamic_cast<const Botan::RSA_PrivateKey*>(&k) != nullptr;
}
void use(const Botan::ECDSA_PublicKey& pub, std::unique_ptr<Botan::ECDH_PrivateKey> key);
