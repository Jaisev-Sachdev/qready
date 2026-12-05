package lexical

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func inp(lang, rel, src string) detect.Input {
	return detect.Input{Rel: rel, Lang: lang, Src: []byte(src), Context: model.CtxProd}
}

// keys renders findings as "RULE:ALG:LINE".
func keys(fs []model.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s:%s:%d", f.RuleID, f.Algorithm, f.Loc.StartLine))
	}
	sort.Strings(out)
	return out
}

func run(t *testing.T, lang, src string) []model.Finding {
	t.Helper()
	out, err := New(Languages...).Detect(inp(lang, "f", src))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range out.Findings {
		if f.Tier != model.TierLexical || f.Confidence != model.ConfMedium {
			t.Errorf("finding %s has tier %s confidence %s", f.RuleID, f.Tier, f.Confidence)
		}
	}
	return out.Findings
}

func TestDetectTable(t *testing.T) {
	cases := []struct {
		name, lang, src string
		want            []string
	}{
		// ---- C / C++ positives ----
		{"openssl rsa keygen", "c", "#include <openssl/rsa.h>\nvoid f(){ RSA_generate_key_ex(r, 2048, e, NULL); }\n",
			[]string{"QR110:RSA:2"}},
		{"openssl evp type as key-creating argument", "c", "#include <openssl/evp.h>\nctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);\nk = EVP_PKEY_ED25519;\np = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED448, NULL, b, 57);\nEVP_PKEY_set_type(pk, EVP_PKEY_RSA_PSS);\nif (EVP_PKEY_get_base_id(pk) == EVP_PKEY_DH) return 0;\nq = EVP_PKEY_new_raw_public_key_ex(lib, \"X448\", NULL, b, 56);\n",
			[]string{"QR101:X25519:2", "QR101:X448:7", "QR201:Ed448:4", "QR201:RSA:5"}},
		{"openssl tls 1.2 method", "c", "#include <openssl/ssl.h>\nSSL_CTX *c = SSL_CTX_new(TLSv1_2_client_method());\nSSL_CTX *d = SSL_CTX_new(TLS_client_method());\n",
			[]string{"QR304:TLS1.2:2"}},
		{"gnutls name lookup is not use", "c", "#include <gnutls/gnutls.h>\nconst char *n = gnutls_pk_algorithm_get_name(GNUTLS_PK_RSA);\nif (algo == GNUTLS_PK_EC) return 1;\n",
			nil},
		{"openssl ecdsa + rsa encrypt", "cpp", "#include \"openssl/ecdsa.h\"\nECDSA_do_sign(d, n, k);\nRSA_public_encrypt(n, f, t, r, p);\n",
			[]string{"QR100:RSA:3", "QR201:ECDSA:2"}},
		{"openssl classical group list", "c", "#include <openssl/ssl.h>\nSSL_CTX_set1_groups_list(ctx, \"X25519:P-256\");\n",
			[]string{"QR301:TLS-groups:2"}},
		{"openssl hybrid group list", "c", "#include <openssl/ssl.h>\nSSL_CTX_set1_groups_list(ctx, \"X25519MLKEM768:X25519\");\n",
			[]string{"QR600:X25519MLKEM768:2"}},
		{"openssl auto groups is not a pin", "c", "#include <openssl/ssl.h>\nSSL_set1_groups_list(s, \"auto\");\n",
			nil},
		{"openssl max tls 1.2", "c", "#include <openssl/ssl.h>\nSSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);\n",
			[]string{"QR304:TLS1.2:2"}},
		{"openssl evp by name", "c", "#include <openssl/evp.h>\nk = EVP_PKEY_Q_keygen(NULL, NULL, \"RSA\", (size_t)3072);\nm = EVP_PKEY_Q_keygen(NULL, NULL, \"ML-KEM-768\");\ns = EVP_PKEY_CTX_new_from_name(lib, \"ML-DSA-65\", NULL);\n",
			[]string{"QR110:RSA:2", "QR600:ML-KEM:3", "QR601:ML-DSA:4"}},
		{"secp256k1", "c", "#include <secp256k1.h>\nsecp256k1_ecdsa_sign(ctx, &sig, msg, key, NULL, NULL);\nsecp256k1_ecdh(ctx, out, &pub, key, NULL, NULL);\n",
			[]string{"QR101:ECDH:3", "QR204:secp256k1:2"}},
		{"libsodium", "c", "#include <sodium.h>\ncrypto_box_keypair(pk, sk);\ncrypto_sign_detached(sig, NULL, m, n, sk);\n",
			[]string{"QR101:X25519:2", "QR201:Ed25519:3"}},
		{"liboqs", "c", "#include <oqs/oqs.h>\nOQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);\nOQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_dilithium_3);\n",
			[]string{"QR303:Dilithium:3", "QR600:ML-KEM:2"}},
		{"gnutls", "c", "#include <gnutls/abstract.h>\ngnutls_privkey_generate(k, GNUTLS_PK_EDDSA_ED25519, 0, 0);\n",
			[]string{"QR201:Ed25519:2"}},
		// ---- C negatives ----
		{"no include gate", "c", "void f(){ RSA_generate_key_ex(r, 2048, e, NULL); }\n", nil},
		{"commented include", "c", "// #include <openssl/rsa.h>\nRSA_generate_key_ex(r, 2048, e, NULL);\n", nil},
		{"call in comment", "c", "#include <openssl/rsa.h>\n/* RSA_generate_key_ex(r, 2048, e, NULL); */\n// ECDSA_sign(0, d, n, s, l, k);\n", nil},
		{"call in string", "c", "#include <openssl/rsa.h>\nputs(\"RSA_generate_key_ex( is deprecated\");\n", nil},
		{"identifier lookalike", "c", "#include <openssl/rsa.h>\nint my_RSA_generate_key_ex_wrapper_count;\nint EVP_PKEY_RSAX;\n", nil},
		// ---- JS / TS positives ----
		{"node generateKeyPairSync", "javascript", "const crypto = require('crypto');\nconst { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\ngenerateKeyPair(\"x25519\", cb);\n",
			[]string{"QR101:X25519:3", "QR110:RSA:2"}},
		{"node ecdh + sign + encrypt", "typescript", "import { createECDH, createSign, publicEncrypt } from 'node:crypto';\nconst e = createECDH('prime256v1');\nconst s = createSign('SHA256');\npublicEncrypt(key, buf);\n",
			[]string{"QR100:RSA:4", "QR101:ECDH:2", "QR201:RSA:3"}},
		{"node pq keygen", "javascript", "import crypto from 'crypto';\ncrypto.generateKeyPairSync('ml-kem-768');\ncrypto.generateKeyPairSync('ml-dsa-65');\n",
			[]string{"QR600:ML-KEM:2", "QR601:ML-DSA:3"}},
		{"webcrypto", "javascript", "const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);\nawait crypto.subtle.generateKey('Ed25519', true, ['sign']);\nconst a = { name: 'AES-GCM' };\n",
			[]string{"QR201:ECDSA:1", "QR201:Ed25519:2"}},
		{"jsonwebtoken alg array", "javascript", "const jwt = require('jsonwebtoken');\njwt.verify(t, k, { algorithms: ['HS256', 'RS256', 'ES384'] });\njwt.sign(p, k, { algorithm: 'EdDSA' });\n",
			[]string{"QR200:ECDSA:2", "QR200:Ed25519:3", "QR200:RSA:2"}},
		{"jose", "typescript", "import * as jose from 'jose';\nconst { privateKey } = await jose.generateKeyPair('PS256');\nawait new jose.SignJWT({}).setProtectedHeader({ alg: 'ES256' });\nawait new jose.EncryptJWT({}).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' });\n",
			[]string{"QR100:RSA:4", "QR200:ECDSA:3", "QR200:RSA:2"}},
		{"noble curves", "typescript", "import { secp256k1, schnorr } from '@noble/curves/secp256k1';\nimport { ed25519, x25519 } from '@noble/curves/ed25519';\nconst sig = secp256k1.sign(msg, priv);\nschnorr.sign(m, p);\ned25519.sign(m, p);\nx25519.getSharedSecret(a, b);\n",
			[]string{"QR101:X25519:6", "QR201:Ed25519:5", "QR204:secp256k1:3", "QR204:secp256k1:4"}},
		{"elliptic", "javascript", "const EC = require('elliptic').ec;\nconst ec = new EC('secp256k1');\nconst p = new EC('p256');\n",
			[]string{"QR201:ECDSA:3", "QR204:secp256k1:2"}},
		{"ethers", "javascript", "const { ethers } = require('ethers');\nconst w = ethers.Wallet.createRandom();\nawait w.signMessage('hi');\n",
			[]string{"QR204:secp256k1:2", "QR204:secp256k1:3"}},
		{"tweetnacl", "javascript", "const nacl = require('tweetnacl');\nconst kp = nacl.box.keyPair();\nconst s = nacl.sign.detached(m, sk);\nconst sb = nacl.secretbox(m, n, k);\n",
			[]string{"QR101:X25519:2", "QR201:Ed25519:3"}},
		{"node tls classical pin", "typescript", "import tls from 'node:tls';\ntls.createServer({ ecdhCurve: 'P-256:X25519', maxVersion: 'TLSv1.2' });\n",
			[]string{"QR301:TLS-groups:2", "QR304:TLS1.2:2"}},
		{"node tls hybrid", "javascript", "const https = require('https');\nhttps.createServer({ ecdhCurve: 'X25519MLKEM768:X25519' });\n",
			[]string{"QR600:X25519MLKEM768:2"}},
		{"node tls secureProtocol", "javascript", "const tls = require('tls');\ntls.connect({ host: 'x', secureProtocol: 'TLSv1_2_method' });\ntls.connect({ secureProtocol: 'TLS_method' });\n",
			[]string{"QR304:TLS1.2:2"}},
		{"node-forge", "javascript", "const forge = require('node-forge');\nconst kp = forge.pki.rsa.generateKeyPair({ bits: 2048 });\nconst ct = kp.publicKey.encrypt(secret, 'RSA-OAEP');\nconst ed = forge.pki.ed25519.generateKeyPair();\nconst sig = kp.privateKey.sign(md);\n",
			[]string{"QR100:RSA:3", "QR110:RSA:2", "QR201:Ed25519:4", "QR201:RSA:5"}},
		{"node-forge gate", "javascript", "const kp = forge.pki.rsa.generateKeyPair({ bits: 2048 });\n", nil},
		{"noble post-quantum", "typescript", "import { ml_kem768 } from '@noble/post-quantum/ml-kem';\nimport { ml_dsa65 } from '@noble/post-quantum/ml-dsa';\nconst k = ml_kem768.keygen();\nconst s = ml_dsa65.sign(sk, msg);\n",
			[]string{"QR600:ML-KEM:3", "QR601:ML-DSA:4"}},
		// ---- JS negatives ----
		{"js no import gate", "javascript", "const k = generateKeyPairSync('rsa', {});\njwt.sign(p, k, { algorithm: 'RS256' });\n", nil},
		{"js comment and string", "javascript", "const crypto = require('crypto');\n// crypto.generateKeyPairSync('rsa')\nconst doc = \"call createECDH('prime256v1') here\";\nconst t = `createSign('RSA-SHA256')`;\n", nil},
		{"crypto-js is not node crypto", "javascript", "const CryptoJS = require('crypto-js');\nconst k = generateKeyPairSync('rsa');\n", nil},
		{"jwt hmac only", "javascript", "const jwt = require('jsonwebtoken');\njwt.sign(p, s, { algorithm: 'HS256' });\n", nil},
		// ---- PQ guard ----
		{"pq guard on line", "javascript", "const crypto = require('crypto');\nconst sig = crypto.sign(null, data, mlDsaPrivateKey);\n", nil},
		// ---- Python fallback ----
		{"py cryptography", "python", "from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\nct = pub.encrypt(m, padding.OAEP(mgf=padding.MGF1(h), algorithm=h, label=None))\n# rsa.generate_private_key(1, 2)\n",
			[]string{"QR100:RSA:3", "QR110:RSA:2"}},
		{"py jwt", "python", "import jwt\njwt.decode(tok, key, algorithms=[\"RS256\", \"HS256\"])\n",
			[]string{"QR200:RSA:2"}},
		{"py paramiko", "python", "import paramiko\nk = paramiko.RSAKey.generate(2048)\n",
			[]string{"QR202:SSH-key:2"}},
		{"py nacl", "python", "from nacl.public import PrivateKey, Box\nsk = PrivateKey.generate()\nb = Box(sk, pk)\n",
			[]string{"QR101:X25519:2", "QR101:X25519:3"}},
		{"py oqs", "python", "import oqs\nkem = oqs.KeyEncapsulation('ML-KEM-768')\nsig = oqs.Signature(\"ML-DSA-65\")\nf = oqs.KeyEncapsulation('FrodoKEM-640-AES')\ng = oqs.Signature('Falcon-512')\n",
			[]string{"QR600:FrodoKEM:4", "QR600:ML-KEM:2", "QR601:Falcon:5", "QR601:ML-DSA:3"}},
		{"py pkcs1v15 padding", "python", "from cryptography.hazmat.primitives.asymmetric import padding\nct = pub.encrypt(m, padding.PKCS1v15())\nsig = priv.sign(m, padding.PKCS1v15(), h)\np = padding.PKCS1v15()\n",
			[]string{"QR100:RSA:2", "QR201:RSA:3"}},
		{"py docstring is ignored", "python", "import jwt\n\"\"\"\njwt.decode(t, k, algorithms=['RS256'])\n\"\"\"\n", nil},
		// ---- Java fallback ----
		{"java jca", "java", "import java.security.*;\nimport javax.crypto.KeyAgreement;\nclass A { void f() throws Exception {\n KeyPairGenerator.getInstance(\"RSA\");\n Signature.getInstance(\"SHA256withECDSA\");\n KeyAgreement.getInstance(\"X25519\");\n KeyPairGenerator.getInstance(\"ML-KEM\");\n KeyPairGenerator.getInstance(\"ECDH\");\n Signature.getInstance(\"EdDSA\");\n Cipher.getInstance(\"ECIESwithAES-CBC\");\n}}\n",
			[]string{"QR101:ECDH:10", "QR101:ECDH:8", "QR101:X25519:6", "QR110:RSA:4", "QR201:ECDSA:5", "QR201:Ed25519:9", "QR600:ML-KEM:7"}},
		{"java bouncy castle pq is never classical", "java", "import org.bouncycastle.pqc.crypto.mlkem.*;\nimport org.bouncycastle.crypto.signers.*;\nclass B { void f() {\n MLKEMKeyPairGenerator g = new MLKEMKeyPairGenerator();\n MLDSASigner s = new MLDSASigner();\n ECDSASigner e = new ECDSASigner();\n}}\n",
			[]string{"QR201:ECDSA:6", "QR600:ML-KEM:4", "QR601:ML-DSA:5"}},
		{"java jjwt", "java", "import io.jsonwebtoken.Jwts;\nclass C { void f() { Jwts.builder().signWith(k, Jwts.SIG.RS256); } }\n",
			[]string{"QR200:RSA:2"}},
		{"java jsse", "java", "import javax.net.ssl.*;\nclass D { void f() { System.setProperty(\"jdk.tls.namedGroups\", \"x25519,secp256r1\"); p.setProtocols(new String[] {\"TLSv1.2\"}); } }\n",
			[]string{"QR301:TLS-groups:2", "QR304:TLS1.2:2"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := keys(run(t, c.lang, c.src))
			want := append([]string(nil), c.want...)
			sort.Strings(want)
			if len(got) == 0 && len(want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got  %v\nwant %v", got, want)
			}
		})
	}
}

func TestHybridStatusAndRole(t *testing.T) {
	fs := run(t, "c", "#include <openssl/ssl.h>\n#include <oqs/oqs.h>\nSSL_CTX_set1_groups_list(ctx, \"X25519MLKEM768\");\nOQS_SIG_new(OQS_SIG_alg_dilithium_2);\n")
	var sawHybrid, sawSig bool
	for _, f := range fs {
		if f.RuleID == "QR600" && f.Status == model.StatusHybrid {
			sawHybrid = true
		}
		if f.RuleID == "QR303" && f.Role == model.RoleSIG {
			sawSig = true
		}
	}
	if !sawHybrid || !sawSig {
		t.Fatalf("status/role overrides missing: %+v", fs)
	}
}

func TestFindingFields(t *testing.T) {
	src := "#include <openssl/rsa.h>\n\nint main() {\n    RSA_generate_key_ex(r, 2048, e, NULL);\n}\n"
	fs := run(t, "c", src)
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %v", keys(fs))
	}
	f := fs[0]
	if f.Loc.StartLine != 4 || f.Loc.StartCol != 5 || f.Loc.File != "f" || f.Language != "c" {
		t.Errorf("bad location %+v", f.Loc)
	}
	if f.Symbol != "RSA_generate_key_ex" {
		t.Errorf("symbol = %q", f.Symbol)
	}
	if !strings.HasPrefix(f.Loc.Snippet, "RSA_generate_key_ex(") {
		t.Errorf("snippet = %q", f.Loc.Snippet)
	}
}

func TestDedupeSameLine(t *testing.T) {
	fs := run(t, "c", "#include <openssl/evp.h>\nc = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL), d = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);\n")
	if len(fs) != 1 {
		t.Fatalf("same symbol twice on one line should dedupe, got %v", keys(fs))
	}
}

func TestFactsImports(t *testing.T) {
	out, err := New("javascript").Detect(inp("javascript", "a.js", "const jwt = require('jsonwebtoken');\nimport { ed25519 } from '@noble/curves/ed25519';\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"@noble/curves/ed25519", "jsonwebtoken"}
	if !reflect.DeepEqual(out.Facts.Imports, want) {
		t.Fatalf("imports = %v, want %v", out.Facts.Imports, want)
	}
}
