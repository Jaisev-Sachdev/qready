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
	for _, rt := range db.Runtimes {
		if _, ok := db.Sources[rt.Source]; !ok {
			t.Errorf("runtime %s: unknown source %q", rt.ID, rt.Source)
		}
		if rt.Label == "" || rt.Stack == "" || len(rt.pats) == 0 {
			t.Errorf("runtime %s: needs label, stack and images", rt.ID)
		}
		if rt.Defer == "" && rt.Override == "" {
			t.Errorf("runtime %s: name the settings that turn the default off", rt.ID)
		}
	}
	for _, bad := range []string{
		"as_of: x\nruntimes:\n  - {id: r, images: ['r:*']}\n",
		"as_of: x\nruntimes:\n  - {id: r, images: ['r:*'], since: 'lts'}\n",
		"as_of: x\nruntimes:\n  - {id: r, images: ['r:*'], lines: {'x': '1.2'}}\n",
	} {
		if _, err := dockerParseDB([]byte(bad)); err == nil {
			t.Errorf("accepted bad runtime: %q", bad)
		}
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

func TestRuntimeHybridDefault(t *testing.T) {
	node := &dockerRuntime{Since: "25", Lines: map[string]string{"22": "22.20.0", "24": "24.5.0"}}
	envoy := &dockerRuntime{Since: "1.40", Lines: map[string]string{"1.38": "1.38.4"}}
	for _, c := range []struct {
		rt   *dockerRuntime
		v    string
		want rtVerdict
		th   string
	}{
		{node, "", rtUnknown, ""},
		{node, "22", rtMoving, "22.20.0+"},
		{node, "22.19", rtNo, "22.20.0+"},
		{node, "22.19.9", rtNo, "22.20.0+"},
		{node, "22.20", rtYes, "22.20.0+"},
		{node, "22.20.0", rtYes, "22.20.0+"},
		{node, "24.4.9", rtNo, "24.5.0+"},
		{node, "24.5", rtYes, "24.5.0+"},
		{node, "25", rtYes, "25+"},
		{node, "26.1.0", rtYes, "25+"},
		{node, "20", rtNo, "22.20.0+ in 22.x, 24.5.0+ in 24.x, 25+"},
		{node, "23.11.1", rtNo, "22.20.0+ in 22.x, 24.5.0+ in 24.x, 25+"},
		{envoy, "1", rtMoving, "1.40+"},
		{envoy, "1.38", rtMoving, "1.38.4+"},
		{envoy, "1.38.5", rtYes, "1.38.4+"},
		{envoy, "1.39.1", rtNo, "1.38.4+ in 1.38.x, 1.40+"},
		{envoy, "1.40", rtYes, "1.40+"},
		{envoy, "2", rtYes, "1.40+"},
	} {
		got, th := c.rt.hybridDefault(runtimeVersion(c.v))
		if got != c.want || th != c.th {
			t.Errorf("since %s lines %v, %q: got %d %q, want %d %q", c.rt.Since, c.rt.Lines, c.v, got, th, c.want, c.th)
		}
	}
}

func TestRuntimeVersionFromRef(t *testing.T) {
	for ref, want := range map[string]string{
		"node:22.20.0-bookworm":           "22.20.0",
		"node:22-alpine":                  "22",
		"node:lts-alpine":                 "",
		"node:latest":                     "",
		"envoyproxy/envoy:v1.40.0":        "1.40.0",
		"eclipse-temurin:21.0.5_11-jre":   "21.0.5",
		"localhost:5000/node:24.5":        "24.5",
		"traefik:v3.4.2":                  "3.4.2",
		"caddy:2.10.0-builder-alpine3.22": "2.10.0",
	} {
		if got := tagVersion(ref); got != want {
			t.Errorf("tagVersion(%q) = %q, want %q", ref, got, want)
		}
	}
	re := dockerRuntimePattern("gcr.io/distroless/nodejs{v}-*")
	if m := re.FindStringSubmatch("gcr.io/distroless/nodejs22-debian12:nonroot"); m == nil || m[1] != "22" {
		t.Errorf("{v} capture: %v", m)
	}
	if re.MatchString("gcr.io/distroless/nodejs-debian12:latest") {
		t.Error("{v} must need digits")
	}
	if !dockerRuntimePattern("node:*").MatchString("node:22") || dockerRuntimePattern("node:*").MatchString("xnode:22") {
		t.Error("glob anchoring")
	}
}

func TestDockerfileRuntimeImages(t *testing.T) {
	// The runtime's own TLS decides; the base distro's OpenSSL is not
	// reported for it (node:20-trixie must not get Debian 13's OpenSSL 3.5
	// credit: Node 20 bundles OpenSSL 3.0).
	dockerCheck(t, "node20-trixie", "FROM node:20-trixie\n", []dockerWant{
		{"QR508", "TLS-groups", 1, model.ConfMedium, "Node.js 20 (bundled OpenSSL)"},
	})
	dockerCheck(t, "node22-moving", "FROM node:22-bookworm-slim\n", []dockerWant{
		{"QR507", "X25519MLKEM768", 1, model.ConfLow, "Node.js 22"},
	})
	dockerCheck(t, "node22-old", "FROM node:22.19.0-alpine3.22\n", []dockerWant{
		{"QR508", "TLS-groups", 1, model.ConfMedium, "Node.js 22.19.0"},
	})
	dockerCheck(t, "node24-pinned", "FROM node:24.5.0-alpine3.22\n", []dockerWant{
		{"QR507", "X25519MLKEM768", 1, model.ConfMedium, "Node.js 24.5.0"},
	})
	dockerCheck(t, "node26", "FROM docker.io/library/node:26\n", []dockerWant{
		{"QR507", "X25519MLKEM768", 1, model.ConfMedium, "Node.js 26"},
	})
	dockerCheck(t, "distroless-node", "FROM gcr.io/distroless/nodejs24-debian12:nonroot\n", []dockerWant{
		{"QR507", "X25519MLKEM768", 1, model.ConfLow, "Node.js 24"},
	})
	dockerCheck(t, "temurin21", "FROM eclipse-temurin:21-jre-noble\n", []dockerWant{
		{"QR508", "TLS-groups", 1, model.ConfMedium, "Java 21 (JSSE)"},
	})
	dockerCheck(t, "temurin25.0.5", "FROM eclipse-temurin:25.0.5_11-jre\n", []dockerWant{
		{"QR507", "X25519MLKEM768", 1, model.ConfMedium, "Java 25.0.5"},
	})
	dockerCheck(t, "distroless-java", "FROM gcr.io/distroless/java21-debian12\n", []dockerWant{
		{"QR508", "TLS-groups", 1, model.ConfMedium, "Java 21"},
	})
	dockerCheck(t, "envoy", "FROM envoyproxy/envoy:distroless-v1.40.1\n", []dockerWant{
		{"QR507", "X25519MLKEM768", 1, model.ConfMedium, "Envoy 1.40.1 (BoringSSL)"},
	})
	dockerCheck(t, "caddy-moving", "FROM caddy:2-alpine\n", []dockerWant{
		{"QR507", "X25519MLKEM768", 1, model.ConfLow, "Caddy 2"},
	})
	dockerCheck(t, "traefik-old", "FROM traefik:v2.11.25\n", []dockerWant{
		{"QR508", "TLS-groups", 1, model.ConfMedium, "Traefik 2.11.25"},
	})
	dockerCheck(t, "traefik-3.4.2", "FROM traefik:v3.4.2\n", []dockerWant{
		{"QR507", "X25519MLKEM768", 1, model.ConfMedium, "Traefik 3.4.2"},
	})
	// An OpenSSL package pin does not change the runtime's bundled TLS.
	dockerCheck(t, "node-pin", "FROM node:20-bookworm\nRUN apt-get install -y openssl=3.5.1-1\n", []dockerWant{
		{"QR508", "TLS-groups", 1, model.ConfMedium, "Node.js 20"},
	})
	// OpenSSH still comes from the distro.
	dockerCheck(t, "node-sshd", "FROM node:24-bookworm\nRUN apt-get install -y openssh-server\n", []dockerWant{
		{"QR507", "X25519MLKEM768", 1, model.ConfLow, "Node.js 24"},
		{"QR504", "sntrup761x25519-sha512", 2, model.ConfMedium, "OpenSSH 9.2"},
	})
	for name, src := range map[string]string{
		"node-lts":      "FROM node:lts-alpine\n",         // no version
		"node-digest":   "FROM node:22@sha256:0123abcd\n", // moving tag pinned to an unknown release
		"golang-defers": "FROM golang:1.22-bookworm\n",    // go.mod resolver owns Go
	} {
		dockerCheck(t, name, src, nil)
	}
	got := Dockerfile("Dockerfile", []byte("FROM node:22-bookworm\n"))
	if len(got) != 1 || !strings.Contains(got[0].Message, "pin 22.20.0 or later") || !strings.Contains(got[0].Message, "ecdhCurve") {
		t.Errorf("moving-tag message: %+v", got)
	}
	got = Dockerfile("Dockerfile", []byte("FROM eclipse-temurin:21\n"))
	if len(got) != 1 || !strings.Contains(got[0].Message, "25.0.5+ in 25.x, 27+") {
		t.Errorf("no-default message: %+v", got)
	}
}

// Only the comment block before the first instruction can say that the
// whole image is not for production.
func TestDockerfileNotForProduction(t *testing.T) {
	cases := []struct {
		name, src string
		want      bool
	}{
		{"synapse editable", "# syntax=docker/dockerfile:1\n# This dockerfile builds an editable install of Synapse.\n#\n# Used by `complement.sh`. Not suitable for production use.\n\nARG PYTHON_VERSION=3.13\nFROM python:3.13-slim-trixie\n", true},
		{"not for production", "# NOT FOR PRODUCTION\nFROM debian:trixie\n", true},
		{"do not use", "#Do not use this image in production.\r\nFROM ubuntu:24.04\r\n", true},
		{"across lines", "# This image is not intended for\n# production deployments.\nFROM alpine:3.22\n", true},

		{"condition in another sentence", "# Not for production. Use it if you need a dev box.\nFROM debian:trixie\n", true},

		{"conditional warning", "# Do not use in production without changing the default credentials.\nFROM debian:trixie\n", false},
		{"unless", "# Not suitable for production use unless TLS is enabled\nFROM debian:trixie\n", false},
		{"until", "# Do not use this image in production\n# until you set ADMIN_PASSWORD.\nFROM debian:trixie\n", false},
		{"comment after FROM", "FROM debian:trixie AS dev\n# not for production\nFROM debian:trixie\n", false},
		{"production image", "# Production image for the API.\nFROM debian:trixie\n", false},
		{"tailscale wording", "# Note that this Dockerfile is currently NOT used to build any of the published\n# images.\nFROM alpine:3.24\n", false},
		{"no header", "FROM debian:trixie\n", false},
		{"empty", "", false},
	}
	for _, c := range cases {
		if got := DockerfileNotForProduction([]byte(c.src)); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
