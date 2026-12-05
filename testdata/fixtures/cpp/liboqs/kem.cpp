#include <oqs/oqs.h>
#include <memory>

std::unique_ptr<OQS_KEM, decltype(&OQS_KEM_free)> make_kem() {
    return {OQS_KEM_new(OQS_KEM_alg_ml_kem_768), &OQS_KEM_free};
}

OQS_SIG *make_sig() {
    return OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
}

OQS_KEM *legacy() {
    return OQS_KEM_new(OQS_KEM_alg_kyber_768);
}
