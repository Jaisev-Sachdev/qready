import oqs

KEM_ALG = "ML-KEM-768"

kem = oqs.KeyEncapsulation(KEM_ALG)
sig = oqs.Signature("ML-DSA-65")
old = oqs.KeyEncapsulation("Kyber768")
