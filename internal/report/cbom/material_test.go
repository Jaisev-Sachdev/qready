package cbom

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/material"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

func materialResult(t *testing.T) *model.Result {
	t.Helper()
	nb, na := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)
	files := []struct {
		rel   string
		items []material.Item
	}{
		{"certs/bundle.pem", []material.Item{
			{Kind: material.KindCertificate, Format: "PEM", Subject: "CN=api", Issuer: "CN=root", Algorithm: "RSA", Params: "2048",
				SigAlg: "SHA256-RSA", NotBefore: nb, NotAfter: na, Line: 1},
			{Kind: material.KindCertificate, Format: "PEM", Subject: "CN=pq", Issuer: "CN=pq", Algorithm: "ML-DSA-65",
				SigAlg: "ML-DSA-65", NotBefore: nb, NotAfter: na, IsCA: true, SelfSigned: true, PQ: true, Line: 40},
		}},
		{"certs/req.csr", []material.Item{{Kind: material.KindCSR, Format: "PEM", Subject: "CN=req", Algorithm: "ECDSA", Params: "P-256", SigAlg: "ECDSA-SHA256", Line: 1}}},
		{"deploy/user-cert.pub", []material.Item{{Kind: material.KindCertificate, Format: "OpenSSH", Algorithm: "Ed25519", Line: 1}}},
		{"certs/composite.pem", []material.Item{{Kind: material.KindCertificate, Format: "PEM", Subject: "CN=composite",
			Algorithm: "unknown (2.16.840.1.114027.80.8.1.1)", SigAlg: "unknown (2.16.840.1.114027.80.8.1.1)", Line: 1}}},
		{"deploy/id_ed25519.pub", []material.Item{{Kind: material.KindPublicKey, Format: "OpenSSH", Algorithm: "Ed25519", Line: 1}}},
		{"secrets/old.key", []material.Item{{Kind: material.KindPrivateKey, Format: "PEM", Encrypted: true, Line: 1}}},
		{"conf/trust.jks", []material.Item{{Kind: material.KindKeystore, Format: "JKS", Encrypted: true}}},
		{"conf/ignored.pem", []material.Item{{Kind: material.KindPublicKey, Format: "PEM", Algorithm: "RSA", Params: "4096", Line: 1}}},
	}
	r := &model.Result{
		Tool:     model.ToolInfo{Name: "qready", Version: "test"},
		Target:   model.Target{Name: "repo"},
		ScanTime: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
	}
	rs := ruleset.Default()
	for _, f := range files {
		for _, fi := range material.Findings(f.rel, "", f.items) {
			fi.Context = model.CtxProd
			if err := rs.Apply(&fi); err != nil {
				t.Fatal(err)
			}
			if f.rel == "conf/ignored.pem" {
				fi.Suppressed = true
			}
			r.Findings = append(r.Findings, fi)
		}
	}
	return r
}

type jsonComp struct {
	BOMRef           string `json:"bom-ref"`
	Name             string `json:"name"`
	CryptoProperties struct {
		AssetType             string                 `json:"assetType"`
		CertificateProperties *certificateProperties `json:"certificateProperties"`
		RelatedMaterial       *relatedMaterial       `json:"relatedCryptoMaterialProperties"`
	} `json:"cryptoProperties"`
	Evidence   *evidence  `json:"evidence"`
	Properties []property `json:"properties"`
}

func (c jsonComp) prop(name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

func TestMaterialComponents(t *testing.T) {
	r := materialResult(t)
	for _, v := range []string{Spec16, Spec17} {
		t.Run(v, func(t *testing.T) {
			out, err := Marshal(r, v)
			if err != nil {
				t.Fatal(err)
			}
			validate(t, compileCycloneDX(t, v), out)
			var d struct {
				Components []jsonComp `json:"components"`
				Citations  []citation `json:"citations"`
			}
			if err := json.Unmarshal(out, &d); err != nil {
				t.Fatal(err)
			}
			byRef, byName := map[string]jsonComp{}, map[string]jsonComp{}
			for _, c := range d.Components {
				byRef[c.BOMRef], byName[c.Name] = c, c
			}
			algRef := func(rm *relatedMaterial) string {
				if v == Spec16 {
					return rm.AlgorithmRef
				}
				if len(rm.RelatedCryptographicAssets) == 1 {
					return rm.RelatedCryptographicAssets[0].Ref
				}
				return ""
			}

			// Certificate: subject, validity, signature algorithm and public key.
			cert, ok := byName["CN=api"]
			if !ok || cert.CryptoProperties.AssetType != "certificate" {
				t.Fatalf("no certificate component for CN=api: %+v", d.Components)
			}
			cp := cert.CryptoProperties.CertificateProperties
			if cp.IssuerName != "CN=root" || cp.CertificateFormat != "X.509" || cp.NotValidAfter != "2036-01-01T00:00:00Z" {
				t.Errorf("certificate properties: %+v", cp)
			}
			sigRef, pkRef := cp.SignatureAlgorithmRef, cp.SubjectPublicKeyRef
			if v == Spec17 {
				for _, ra := range cp.RelatedCryptographicAssets {
					switch ra.Type {
					case "algorithm":
						sigRef = ra.Ref
					case "publicKey":
						pkRef = ra.Ref
					}
				}
			}
			if byRef[sigRef].Name != "SHA256-RSA" {
				t.Errorf("signature algorithm ref %q -> %q", sigRef, byRef[sigRef].Name)
			}
			pk := byRef[pkRef]
			if rm := pk.CryptoProperties.RelatedMaterial; rm == nil || rm.Type != "public-key" || rm.Size != 2048 || byRef[algRef(rm)].Name != "RSA-2048" {
				t.Errorf("certificate public key %q: %+v", pkRef, pk)
			}
			if cert.Evidence == nil || cert.Evidence.Occurrences[0].Location != "certs/bundle.pem" || cert.Evidence.Occurrences[0].Line != 1 {
				t.Errorf("certificate evidence: %+v", cert.Evidence)
			}
			if cert.prop("qready:rules") != "QR700" || cert.prop("qready:quantum") != "vulnerable" {
				t.Errorf("certificate properties: %+v", cert.Properties)
			}

			if pq := byName["CN=pq"]; pq.prop("qready:quantum") != "pq" || pq.prop("qready:is_ca") != "true" || pq.prop("qready:rules") != "QR705" {
				t.Errorf("PQ certificate: %+v", pq.Properties)
			}
			// A request is related material, not a certificate.
			csr := byName["certificate request: CN=req"]
			if rm := csr.CryptoProperties.RelatedMaterial; csr.CryptoProperties.AssetType != "related-crypto-material" ||
				rm == nil || rm.Type != "other" || rm.Format != "PKCS#10" {
				t.Errorf("CSR: %+v", csr)
			} else if v == Spec16 && byRef[rm.AlgorithmRef].Name != "ECDSA-SHA256" {
				t.Errorf("CSR algorithm ref %q", rm.AlgorithmRef)
			} else if v == Spec17 && len(rm.RelatedCryptographicAssets) != 2 {
				t.Errorf("CSR related assets: %+v", rm.RelatedCryptographicAssets)
			}

			if oc := byName["certificate in deploy/user-cert.pub"]; oc.CryptoProperties.CertificateProperties == nil ||
				oc.CryptoProperties.CertificateProperties.CertificateFormat != "OpenSSH" {
				t.Errorf("OpenSSH certificate: %+v", oc)
			}

			// An unrecognised algorithm gets no algorithm asset and no ref.
			comp := byName["CN=composite"]
			if cp := comp.CryptoProperties.CertificateProperties; cp == nil || cp.SignatureAlgorithmRef != "" ||
				(v == Spec17 && len(cp.RelatedCryptographicAssets) != 1) {
				t.Errorf("composite certificate: %+v", comp)
			}
			if pk := byName["public key: unknown (2.16.840.1.114027.80.8.1.1) (CN=composite)"]; pk.CryptoProperties.RelatedMaterial == nil ||
				algRef(pk.CryptoProperties.RelatedMaterial) != "" {
				t.Errorf("composite public key: %+v", pk)
			}
			for _, c := range d.Components {
				if c.CryptoProperties.AssetType == "algorithm" && strings.HasPrefix(c.Name, "unknown") {
					t.Errorf("algorithm asset for an unrecognised algorithm: %s", c.Name)
				}
			}

			ssh := byName["public key: Ed25519 (deploy/id_ed25519.pub)"]
			if rm := ssh.CryptoProperties.RelatedMaterial; rm == nil || rm.Format != "OpenSSH" || byRef[algRef(rm)].Name != "Ed25519" {
				t.Errorf("SSH public key: %+v", ssh)
			}

			// A passphrase-protected key: type known, algorithm not.
			priv := byName["private key: unknown (secrets/old.key)"]
			if rm := priv.CryptoProperties.RelatedMaterial; rm == nil || rm.Type != "private-key" || algRef(rm) != "" || priv.prop("qready:passphrase_protected") != "true" {
				t.Errorf("private key: %+v", priv)
			}

			ks := byName["keystore: JKS (conf/trust.jks)"]
			if rm := ks.CryptoProperties.RelatedMaterial; rm == nil || rm.Type != "other" || rm.Format != "JKS" || ks.prop("qready:inspected") != "false" {
				t.Errorf("keystore: %+v", ks)
			}
			if strings.HasSuffix(ks.BOMRef, "/0") {
				t.Errorf("keystore ref %q carries a zero line", ks.BOMRef)
			}

			for _, c := range d.Components {
				if strings.Contains(c.Name, "ignored.pem") || strings.Contains(c.Name, "RSA-4096") {
					t.Errorf("suppressed material rendered: %s", c.Name)
				}
			}

			if v == Spec17 {
				found := false
				for _, c := range d.Citations {
					if strings.HasPrefix(c.Note, "Parsed from a key, certificate or keystore file") {
						found = len(c.Pointers) > 0
					}
				}
				if !found {
					t.Errorf("no citation for material components: %+v", d.Citations)
				}
			}
		})
	}
}
