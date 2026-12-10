package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/forensics"
)

func buildCLICompromisedFixture(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	plantedSecret := "AKIAIOSFODNN7EXAMPLE"

	mustWrite := func(rel, content string, mode os.FileMode) {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := os.Chmod(full, mode); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
	}

	mustWrite("meta/started_at", "2026-12-09T11:55:00Z\n", 0o644)
	mustWrite("meta/completed_at", "2026-12-09T11:55:04Z\n", 0o644)
	mustWrite("etc/hostname", "cli-ir-host-01\n", 0o644)
	mustWrite("etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n", 0o644)
	mustWrite("proc/sys/kernel/random/boot_id", "11111111-2222-4333-8444-555555555555\n", 0o644)
	mustWrite("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n", 0o644)
	mustWrite("etc/ld.so.preload", "/tmp/.evil_hook.so\n", 0o644)

	mustWrite("proc/100/status", "Name:\tnginx\nPPid:\t1\nUid:\t33\t33\t33\t33\n", 0o644)
	mustWrite("proc/100/comm", "nginx\n", 0o644)
	mustWrite("proc/100/cmdline", "nginx: worker process\x00", 0o644)
	mustWrite("proc/100/exe_target", "/usr/sbin/nginx\n", 0o644)

	mustWrite("proc/200/status", "Name:\tsh\nPPid:\t100\nUid:\t33\t33\t33\t33\n", 0o644)
	mustWrite("proc/200/comm", "sh\n", 0o644)
	mustWrite("proc/200/cmdline", "/bin/sh\x00-c\x00/tmp/.c2 AWS_ACCESS_KEY_ID="+plantedSecret+"\x00", 0o644)
	if err := os.Symlink("/tmp/.c2 (deleted)", filepath.Join(root, "proc/200/exe")); err != nil {
		t.Fatalf("symlink deleted exe: %v", err)
	}

	mustWrite("network/ss_tupna.txt", strings.Join([]string{
		"Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process",
		"tcp   ESTAB  0      0      10.0.0.5:42100     198.51.100.88:4444 users:((\"sh\",pid=200,fd=3))",
	}, "\n")+"\n", 0o644)

	return root, plantedSecret
}

func TestV4CLI_HelpTopics_Defend_And_ForensicsCaptureVerifyTamper(t *testing.T) {
	// 1. Help topics for defend, forensics, and serve pass ui.ValidateCopy and expose expected flags.
	for topic, tokens := range map[string][]string{
		"":          {"defend <target>", "forensics"},
		"defend":    {"--mode", "--auto-contain", "--state-dir", "--forensics-dir", "--ssh-key", "--host-key-fp", "--known-hosts", "--llm-api-key", "--enable-ct", "--trace", "--json"},
		"forensics": {"forensics capture", "forensics verify", "--output-dir", "--encrypt", "--stix-out", "--docker-proxy", "--ai-export", "--pubkey", "--check-ledger", "--json"},
		"serve":     {"--auto-contain", "--forensics-dir"},
	} {
		var out, errBuf bytes.Buffer
		argv := []string{"help"}
		if topic != "" {
			argv = append(argv, topic)
		}
		code := Execute(context.Background(), argv, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("Execute(%v) exited %d: %s", argv, code, errBuf.String())
		}
		assertCleanCopy(t, "help "+topic, out.String())
		for _, tok := range tokens {
			if !strings.Contains(out.String(), tok) {
				t.Errorf("help %q missing expected token %q:\n%s", topic, tok, out.String())
			}
		}
	}

	compFixture, plantedSecret := buildCLICompromisedFixture(t)

	// 2. Zero-config `kyuu defend <target>` terminal + `--json` execution without any kyuu.yaml.
	defendState := t.TempDir()
	defendForensics := filepath.Join(defendState, "dfir-bundles")

	var out, errBuf bytes.Buffer
	code := Execute(context.Background(), []string{
		"defend", compFixture,
		"--state-dir", defendState,
		"--forensics-dir", defendForensics,
		"--auto-contain", "dry-run",
		"--trace",
		"--no-llm",
		"--no-color",
		"--passphrase", "cli-defend-test-pass",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("kyuu defend terminal failed (code=%d): %s\nstdout:\n%s", code, errBuf.String(), out.String())
	}
	assertCleanCopy(t, "kyuu defend stdout", out.String())
	for _, want := range []string{
		"KYUU defend",
		"posture_defense -> emergency_ir [AUTO-ESCALATED]",
		"Sealed forensic evidence bundle",
		"Emergency containment · mode=dry_run · forensic_frozen=true",
		"198.51.100.88",
		"Multi-agent trace",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("kyuu defend stdout missing %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), plantedSecret) {
		t.Fatalf("planted secret %q leaked into kyuu defend stdout", plantedSecret)
	}

	// Also verify `kyuu defend <target> --json` produces structured MissionReport JSON.
	out.Reset()
	errBuf.Reset()
	jsonState := t.TempDir()
	code = Execute(context.Background(), []string{
		"--no-llm",
		"--passphrase", "cli-defend-json-pass",
		"defend", compFixture,
		"--state-dir", jsonState,
		"--auto-contain", "observe",
		"--json",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("kyuu defend --json failed (code=%d): %s", code, errBuf.String())
	}
	var missionRep agents.MissionReport
	if err := json.Unmarshal(out.Bytes(), &missionRep); err != nil {
		t.Fatalf("unmarshal MissionReport JSON: %v\n%s", err, out.String())
	}
	if !missionRep.Escalated || missionRep.FinalMode != agents.ModeEmergencyIR || missionRep.ForensicBundle == nil {
		t.Fatalf("unexpected MissionReport JSON: escalated=%t final_mode=%s bundle=%v",
			missionRep.Escalated, missionRep.FinalMode, missionRep.ForensicBundle)
	}

	// 3. `kyuu forensics capture <target> --encrypt --stix-out ... --json`
	fStateDir := t.TempDir()
	fOutDir := filepath.Join(fStateDir, "evidence-out")
	stixPath := filepath.Join(fStateDir, "incident.stix21.json")

	out.Reset()
	errBuf.Reset()
	code = Execute(context.Background(), []string{
		"forensics", "capture", compFixture,
		"--output-dir", fOutDir,
		"--state-dir", fStateDir,
		"--encrypt",
		"--stix-out", stixPath,
		"--passphrase", "cli-forensics-pass",
		"--no-color",
		"--json",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("kyuu forensics capture failed (code=%d): %s", code, errBuf.String())
	}
	if strings.Contains(out.String(), plantedSecret) {
		t.Fatalf("planted secret leaked into forensics capture JSON")
	}

	var capRes app.ForensicsCaptureResult
	if err := json.Unmarshal(out.Bytes(), &capRes); err != nil {
		t.Fatalf("unmarshal ForensicsCaptureResult: %v\n%s", err, out.String())
	}
	if !capRes.Encrypted || !capRes.LedgerAnchored || capRes.BundlePath == "" || capRes.MerkleRoot == "" {
		t.Fatalf("unexpected ForensicsCaptureResult: %+v", capRes)
	}

	stixRaw, err := os.ReadFile(stixPath)
	if err != nil {
		t.Fatalf("read exported STIX 2.1 file: %v", err)
	}
	if strings.Contains(string(stixRaw), plantedSecret) {
		t.Fatalf("planted secret leaked into exported STIX 2.1 JSON")
	}
	var stixDoc map[string]any
	if err := json.Unmarshal(stixRaw, &stixDoc); err != nil {
		t.Fatalf("parse STIX 2.1 JSON: %v", err)
	}
	if stixDoc["type"] != "bundle" {
		t.Fatalf("expected STIX 2.1 bundle object, got type=%v", stixDoc["type"])
	}

	// 4. `kyuu forensics verify <bundle-path> --state-dir ... --check-ledger --json` -> exit 0!
	out.Reset()
	errBuf.Reset()
	code = Execute(context.Background(), []string{
		"forensics", "verify", capRes.BundlePath,
		"--state-dir", fStateDir,
		"--check-ledger",
		"--passphrase", "cli-forensics-pass",
		"--no-color",
		"--json",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("kyuu forensics verify (valid bundle) failed (code=%d): %s", code, errBuf.String())
	}
	var verRep forensics.VerificationReport
	if err := json.Unmarshal(out.Bytes(), &verRep); err != nil {
		t.Fatalf("unmarshal VerificationReport: %v", err)
	}
	if !verRep.Valid || !verRep.LedgerVerified || verRep.MerkleRoot != capRes.MerkleRoot {
		t.Fatalf("unexpected VerificationReport: %+v", verRep)
	}

	// Also verify explicit --pubkey flag works and terminal verify output passes clean copy rules.
	out.Reset()
	errBuf.Reset()
	code = Execute(context.Background(), []string{
		"forensics", "verify", capRes.BundlePath,
		"--state-dir", fStateDir,
		"--pubkey", capRes.Ed25519PubKeyHex,
		"--check-ledger",
		"--passphrase", "cli-forensics-pass",
		"--no-color",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("kyuu forensics verify terminal failed (code=%d): %s", code, errBuf.String())
	}
	assertCleanCopy(t, "kyuu forensics verify stdout", out.String())

	// 5. Tamper 1 byte in a copy of the bundle -> `kyuu forensics verify` MUST exit non-zero (code == 1)!
	origBytes, err := os.ReadFile(capRes.BundlePath)
	if err != nil {
		t.Fatalf("read bundle bytes: %v", err)
	}
	tamperedBytes := append([]byte(nil), origBytes...)
	mid := len(tamperedBytes) / 2
	tamperedBytes[mid] ^= 0xFF
	if tamperedBytes[mid] == origBytes[mid] {
		tamperedBytes[mid] = origBytes[mid] + 1
	}
	tamperedPath := filepath.Join(t.TempDir(), filepath.Base(capRes.BundlePath))
	if err := os.WriteFile(tamperedPath, tamperedBytes, 0o400); err != nil {
		t.Fatalf("write tampered bundle: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	code = Execute(context.Background(), []string{
		"forensics", "verify", tamperedPath,
		"--state-dir", fStateDir,
		"--passphrase", "cli-forensics-pass",
		"--no-color",
	}, strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected non-zero exit code on tampered evidence bundle, got 0 (stdout=%s)", out.String())
	}

	// 6. Tamper Audit Ledger anchor -> `kyuu forensics verify --check-ledger` MUST exit non-zero!
	ledgerPath := filepath.Join(fStateDir, "audit_ledger.jsonl")
	ledgerRaw, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	corruptedLedger := strings.Replace(string(ledgerRaw), capRes.MerkleRoot, strings.Repeat("0", len(capRes.MerkleRoot)), 1)
	if err := os.WriteFile(ledgerPath, []byte(corruptedLedger), 0o600); err != nil {
		t.Fatalf("write corrupted ledger: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	code = Execute(context.Background(), []string{
		"forensics", "verify", capRes.BundlePath,
		"--state-dir", fStateDir,
		"--check-ledger",
		"--passphrase", "cli-forensics-pass",
		"--no-color",
	}, strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected non-zero exit code when ledger anchor is tampered, got 0")
	}
}
