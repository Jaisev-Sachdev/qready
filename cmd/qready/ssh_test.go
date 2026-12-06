package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSSHServer listens on loopback and answers each connection with an
// identification line and a KEXINIT offering kex.
func fakeSSHServer(t *testing.T, ident string, kex []string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	payload := append([]byte{20}, make([]byte, 16)...)
	for _, l := range [][]string{kex, {"ssh-ed25519"}, {"aes128-ctr"}, {"aes128-ctr"}, {"hmac-sha2-256"}, {"hmac-sha2-256"}, {"none"}, {"none"}, nil, nil} {
		s := strings.Join(l, ",")
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(s)))
		payload = append(payload, s...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	pad := 8 - (len(payload)+5)%8
	if pad < 4 {
		pad += 8
	}
	pkt := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+pad+1))
	pkt = append(append(append(pkt, byte(pad)), payload...), make([]byte, pad)...)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = bufio.NewReader(c).ReadString('\n') // the client's identification
				_, _ = c.Write(append([]byte(ident+"\r\n"), pkt...))
			}()
		}
	}()
	return ln.Addr().String()
}

func TestSSHCommand(t *testing.T) {
	cfg := t.TempDir()
	for _, k := range []string{"XDG_CONFIG_HOME", "AppData", "HOME"} {
		t.Setenv(k, cfg)
	}
	pq := fakeSSHServer(t, "SSH-2.0-OpenSSH_10.2", []string{"mlkem768x25519-sha256", "curve25519-sha256"})
	code, out, errb := cli(t, "ssh", pq, "--format", "json")
	if code != 0 {
		t.Fatalf("ssh: exit %d, stderr %q", code, errb)
	}
	if !strings.Contains(errb, "qready ssh: what this probe does") {
		t.Errorf("first use should print the notice: %q", errb)
	}
	var res struct {
		SSHProbes []struct {
			Target string   `json:"target"`
			PQKEX  []string `json:"pq_kex"`
		} `json:"ssh_probes"`
		Findings []struct {
			RuleID string `json:"rule_id"`
		} `json:"findings"`
		Score struct {
			KEX struct {
				State string `json:"state"`
			} `json:"kex"`
			Visibility struct {
				Reason string `json:"reason"`
			} `json:"visibility"`
		} `json:"score"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.SSHProbes) != 1 || res.SSHProbes[0].Target != pq || len(res.SSHProbes[0].PQKEX) != 1 ||
		len(res.Findings) != 1 || res.Findings[0].RuleID != "QR603" || res.Score.KEX.State != "protected" ||
		!strings.Contains(res.Score.Visibility.Reason, "SSH probed (1)") {
		t.Errorf("unexpected result: %s", out)
	}

	// A classical-only server makes the key-exchange verdict "at risk".
	old := fakeSSHServer(t, "SSH-2.0-OpenSSH_8.9p1", []string{"curve25519-sha256", "ecdh-sha2-nistp256"})
	code, _, _ = cli(t, "ssh", old, "--no-such-flag")
	if code != 2 {
		t.Errorf("bad flag: exit %d", code)
	}
	code, out, errb = cli(t, "ssh", old)
	if code != 0 || !strings.Contains(out, "SSH ENDPOINT") || !strings.Contains(out, "none offered") ||
		!strings.Contains(out, "offers no post-quantum key exchange") {
		t.Errorf("text output: exit %d\n%s\n%s", code, out, errb)
	}

	// scan --ssh-target folds the endpoint into the report.
	dir := t.TempDir()
	code, _, errb = cli(t, "scan", sample, "--ssh-target", old, "--format", "json", "--out-dir", dir)
	if code != 0 {
		t.Fatalf("scan --ssh-target: exit %d, %q", code, errb)
	}
	b, err := os.ReadFile(filepath.Join(dir, "qready.json"))
	if err != nil || !strings.Contains(string(b), `"ssh_probes"`) || !strings.Contains(string(b), `"QR312"`) {
		t.Errorf("scan report lacks the SSH probe: %v", err)
	}
}

func TestFailedSSHTargetIsAToolError(t *testing.T) {
	cfg := t.TempDir()
	for _, k := range []string{"XDG_CONFIG_HOME", "AppData", "HOME"} {
		t.Setenv(k, cfg)
	}
	dir := t.TempDir()
	// Port 1 on loopback: refused locally, nothing leaves the machine.
	code, _, errb := cli(t, "scan", sample, "--ssh-target", "127.0.0.1:1", "--format", "json", "--out-dir", dir)
	if code != 2 || !strings.Contains(errb, "1 of 1 endpoint probes failed") {
		t.Errorf("scan: exit %d, stderr %q", code, errb)
	}
	b, err := os.ReadFile(filepath.Join(dir, "qready.json"))
	if err != nil || !strings.Contains(string(b), "endpoint not measured") {
		t.Errorf("the report should still be written, with a note: %v", err)
	}
	if code, _, errb := cli(t, "ssh", "127.0.0.1:1", "--timeout", "3s"); code != 2 || !strings.Contains(errb, "could not be probed") {
		t.Errorf("ssh: exit %d, stderr %q", code, errb)
	}
	if code, _, errb := cli(t, "scan", sample, "--offline", "--ssh-target", "127.0.0.1:1"); code != 2 || !strings.Contains(errb, "--offline cannot be combined with --ssh-target") {
		t.Errorf("offline: exit %d, stderr %q", code, errb)
	}
	if code, _, _ := cli(t, "ssh"); code != 2 {
		t.Errorf("ssh without a target: exit %d", code)
	}
}
