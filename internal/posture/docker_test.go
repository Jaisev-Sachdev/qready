package posture

import (
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

type dockerWant struct {
	rule string
	alg  string
	line int
	conf model.Confidence
	sub  string // substring of Params
}

func dockerCheck(t *testing.T, name, src string, want []dockerWant) {
	t.Helper()
	got := Dockerfile("Dockerfile", []byte(src))
	if len(got) != len(want) {
		t.Fatalf("%s: got %d findings, want %d: %+v", name, len(got), len(want), got)
	}
	for i, w := range want {
		f := got[i]
		if f.RuleID != w.rule || f.Algorithm != w.alg || f.Loc.StartLine != w.line || f.Confidence != w.conf ||
			!strings.Contains(f.Params, w.sub) {
			t.Errorf("%s[%d]: got %s %s line %d %s params=%q; want %s %s line %d %s params~%q (%s)",
				name, i, f.RuleID, f.Algorithm, f.Loc.StartLine, f.Confidence, f.Params,
				w.rule, w.alg, w.line, w.conf, w.sub, f.Message)
		}
		if f.Tier != model.TierPosture || f.Loc.File != "Dockerfile" || f.Message == "" || f.Loc.Snippet == "" {
			t.Errorf("%s[%d]: bad common fields %+v", name, i, f)
		}
		if err := ruleset.Default().Apply(&f); err != nil {
			t.Errorf("%s[%d]: %v", name, i, err)
		}
	}
}

func TestDockerfileMultiStage(t *testing.T) {
	src := `# syntax=docker/dockerfile:1
ARG GO_VERSION=1.24
FROM golang:${GO_VERSION}-bookworm AS build
RUN apt-get install -y openssl=3.0.15-1~deb12u1
FROM --platform=$BUILDPLATFORM debian:trixie-slim@sha256:0123abcd AS runtime
RUN apt-get update && apt-get install -y \
    ca-certificates \
    openssh-server \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/app /app
`
	// The build stage's bookworm image and openssl pin are not the runtime.
	dockerCheck(t, "multistage", src, []dockerWant{
		{"QR502", "X25519MLKEM768", 5, model.ConfMedium, "OpenSSL 3.5"},
		{"QR504", "mlkem768x25519-sha256", 8, model.ConfMedium, "OpenSSH 10.0"},
	})
}

func TestDockerfileARGBase(t *testing.T) {
	dockerCheck(t, "arg", "ARG BASE=alpine:3.21\nFROM ${BASE}\nCMD [\"/app\"]\n", []dockerWant{
		{"QR503", "TLS-groups", 2, model.ConfMedium, "OpenSSL 3.3"},
	})
	dockerCheck(t, "arg-default", "FROM ${BASE:-ubuntu:24.04}\n", []dockerWant{
		{"QR503", "TLS-groups", 1, model.ConfMedium, "OpenSSL 3.0"},
	})
	// ARG without default: unresolved, so nothing is claimed.
	dockerCheck(t, "arg-unset", "ARG BASE\nFROM $BASE\n", nil)
}

func TestDockerfilePinsOverrideBase(t *testing.T) {
	src := "FROM alpine:3.22\nRUN apk add --no-cache openssl=3.3.2-r1 openssh=9.6_p1-r0\n"
	dockerCheck(t, "apk-pins", src, []dockerWant{
		{"QR503", "TLS-groups", 2, model.ConfMedium, "pinned openssl 3.3.2-r1"},
		{"QR504", "sntrup761x25519-sha512", 2, model.ConfMedium, "OpenSSH 9.6"},
	})
	src = "FROM registry.access.redhat.com/ubi8/ubi:8.10\nRUN dnf install -y openssl-1:1.1.1k-12.el8 && dnf clean all\n"
	dockerCheck(t, "dnf-pin", src, []dockerWant{
		{"QR503", "TLS-groups", 2, model.ConfMedium, "OpenSSL 1.1"},
	})
}

func TestDockerfileStageChain(t *testing.T) {
	src := `FROM debian:bookworm AS base
RUN apt-get install -y openssl=3.5.1-1
FROM base AS final
USER nobody
`
	dockerCheck(t, "chain", src, []dockerWant{
		{"QR502", "X25519MLKEM768", 2, model.ConfMedium, "OpenSSL 3.5"},
	})
}

func TestDockerfileNoClaim(t *testing.T) {
	for name, src := range map[string]string{
		"scratch":           "FROM golang:1.24-bookworm AS b\nRUN go build\nFROM scratch\nCOPY --from=b /app /app\n",
		"distroless-static": "FROM gcr.io/distroless/static-debian12:nonroot\n",
		"moving-tag":        "FROM golang:1.24\n",
		"no-from":           "# just a comment\n",
		"empty":             "",
	} {
		dockerCheck(t, name, src, nil)
	}
}

func TestDockerfileUnverifiedDistroIsLow(t *testing.T) {
	dockerCheck(t, "distroless-base", "FROM gcr.io/distroless/base-debian12\n", []dockerWant{
		{"QR503", "TLS-groups", 1, model.ConfLow, "OpenSSL 3.0"},
	})
}

func TestDockerfileOldOpenSSH(t *testing.T) {
	src := "FROM ubuntu:20.04\nRUN apt-get update && apt-get install -y openssh-server\n"
	dockerCheck(t, "focal", src, []dockerWant{
		{"QR503", "TLS-groups", 1, model.ConfMedium, "OpenSSL 1.1.1"},
		{"QR505", "SSH-kex", 2, model.ConfMedium, "OpenSSH 8.2"},
	})
}

func TestDockerfileHeredocAndEscape(t *testing.T) {
	src := "FROM debian:12\nRUN <<EOF\napt-get install -y openssh-server=1:9.2p1-2+deb12u3\nEOF\n"
	dockerCheck(t, "heredoc", src, []dockerWant{
		{"QR503", "TLS-groups", 1, model.ConfMedium, "OpenSSL 3.0"},
		{"QR504", "sntrup761x25519-sha512", 3, model.ConfMedium, "OpenSSH 9.2"},
	})
	src = "# escape=`\nFROM mcr.microsoft.com/windows/servercore:ltsc2022\nRUN powershell -Command `\n  Write-Host hi\n"
	dockerCheck(t, "escape", src, nil)
}

// BuildKit skips blank lines inside a continuation, so the pin after one
// still belongs to the RUN.
func TestDockerfileBlankLineInContinuation(t *testing.T) {
	src := "FROM debian:12-slim\nRUN apt-get update && apt-get install -y \\\n\n    libssl3=3.5.1-1 \\\n    curl\n"
	dockerCheck(t, "blank-continuation", src, []dockerWant{
		{"QR502", "X25519MLKEM768", 4, model.ConfMedium, "pinned libssl3 3.5.1-1"},
	})
}

// $((1<<n)) and <<< here-strings are not heredocs: the final FROM is still
// read. Several heredocs in one RUN are read in order.
func TestDockerfileHeredocWords(t *testing.T) {
	src := "FROM golang:1.24 AS build\nSHELL [\"/bin/bash\", \"-c\"]\nRUN grep -q x <<<\"$(go env)\" && echo $((1<<n))\nFROM debian:12-slim\n"
	dockerCheck(t, "arith", src, []dockerWant{
		{"QR503", "TLS-groups", 4, model.ConfMedium, "OpenSSL 3.0"},
	})
	src = "FROM debian:12\nRUN <<A cat && bash <<-\"B\"\necho hi\nA\napt-get install -y libssl3=3.5.1-1\nB\nUSER nobody\n"
	dockerCheck(t, "two-heredocs", src, []dockerWant{
		{"QR502", "X25519MLKEM768", 5, model.ConfMedium, "pinned libssl3 3.5.1-1"},
	})
}

// ENV set in a parent stage is part of its image and reaches FROM <stage>;
// ARG does not outlive its stage.
func TestDockerfileEnvInherited(t *testing.T) {
	src := "FROM debian:13 AS base\nENV SSLV=3.0.11-1\nFROM base\nRUN apt-get install -y libssl3=${SSLV}\n"
	dockerCheck(t, "env-inherited", src, []dockerWant{
		{"QR503", "TLS-groups", 4, model.ConfMedium, "pinned libssl3 3.0.11-1"},
	})
	src = "FROM debian:13 AS base\nARG SSLV=3.0.11-1\nFROM base\nRUN apt-get install -y libssl3=${SSLV}\n"
	dockerCheck(t, "arg-not-inherited", src, []dockerWant{
		{"QR502", "X25519MLKEM768", 1, model.ConfMedium, "OpenSSL 3.5"},
	})
}

func TestDockerNormRefAndGlob(t *testing.T) {
	for in, want := range map[string]string{
		"debian:12":                         "debian:12",
		"docker.io/library/Debian:12-slim":  "debian:12-slim",
		"alpine":                            "alpine:latest",
		"python:3.12-slim-trixie@sha256:ab": "python:3.12-slim-trixie",
		"gcr.io/distroless/base-debian12":   "gcr.io/distroless/base-debian12:latest",
		"localhost:5000/app":                "localhost:5000/app:latest",
		"scratch":                           "",
	} {
		if got := dockerNormRef(in); got != want {
			t.Errorf("dockerNormRef(%q) = %q, want %q", in, got, want)
		}
	}
	for _, c := range []struct {
		pat, s string
		want   bool
	}{
		{"*:*bookworm*", "golang:1.24-bookworm", true},
		{"*:*bookworm*", "python:3.12-slim-bookworm", true},
		{"debian:12*", "debian:12-slim", true},
		{"debian:12*", "debian:13", false},
		{"gcr.io/distroless/*debian12*", "gcr.io/distroless/cc-debian12:latest", true},
		{"alpine:3.2?", "alpine:3.22", true},
		{"alpine:3.2?", "alpine:3.2", false},
	} {
		if got := dockerGlob(c.pat, c.s); got != c.want {
			t.Errorf("dockerGlob(%q, %q) = %v", c.pat, c.s, got)
		}
	}
}

func TestImagesDBIntegrity(t *testing.T) {
	db, err := dockerLoadDB()
	if err != nil {
		t.Fatal(err)
	}
	if db.AsOf == "" {
		t.Error("images.yaml: missing as_of")
	}
	for _, d := range db.Distros {
		if d.OpenSSL != "none" {
			if _, _, _, ok := dockerMajMin(d.OpenSSL); !ok {
				t.Errorf("%s: bad openssl %q", d.ID, d.OpenSSL)
			}
		}
		if _, ok := db.Sources[d.Source]; !ok {
			t.Errorf("%s: unknown source %q", d.ID, d.Source)
		}
	}
	if _, err := dockerParseDB([]byte("as_of: x\ndistros: []\nimages:\n  - {match: 'a*', distro: nope}\n")); err == nil {
		t.Error("unknown distro reference accepted")
	}
}

func FuzzDockerfile(f *testing.F) {
	for _, s := range []string{
		"ARG GO_VERSION=1.24\nFROM golang:${GO_VERSION}-bookworm AS build\nFROM debian:trixie-slim AS rt\nRUN apt-get install -y \\n openssh-server\n",
		"ARG BASE=alpine:3.21\nFROM ${BASE}\n",
		"FROM alpine:3.22\nRUN apk add openssl=3.3.2-r1 openssh=9.6_p1-r0\n",
		"FROM debian:bookworm AS base\nRUN apt-get install -y openssl=3.5.1-1\nFROM base AS final\nFROM 0\n",
		"FROM debian:12\nRUN <<EOF\napt-get install -y openssh-server=1:9.2p1\nEOF\n",
		"# escape=`\nFROM scratch\nRUN a `\n b\n",
		"ENV A 1\nFROM ${A:-x} AS 1\nARG A\nENV B=\"$A\" C=${A:+y}\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		for _, fd := range Dockerfile("Dockerfile", src) {
			if fd.RuleID == "" || fd.Loc.StartLine < 1 {
				t.Fatalf("malformed finding %+v", fd)
			}
		}
	})
}
