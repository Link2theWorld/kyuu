package security

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var fastTestKDF = Argon2Params{
	Time:      1,
	MemoryKiB: 8 * 1024,
	Threads:   1,
}

func TestVaultLifecycleNoPlaintextOnDiskAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.enc")
	masterPass := "correct-horse-battery-staple-kyuu"

	v, err := OpenVault(vaultPath, masterPass, WithArgon2Params(fastTestKDF))
	if err != nil {
		t.Fatalf("OpenVault create failed: %v", err)
	}

	sshKey := "-----BEGIN OPENSSH PRIVATE KEY-----\nsuper-secret-key-material-do-not-leak\n-----END OPENSSH PRIVATE KEY-----"
	discordWebhook := "https://discord.com/api/webhooks/99999/secretWebhookTokenValue"
	llmAPIKey := "sk-proj-UltraSecretOpenAIKeyValue987654321"

	if err := v.Set("targets/host-01/ssh_key", sshKey); err != nil {
		t.Fatal(err)
	}
	if err := v.Set("notifiers/discord/webhook", discordWebhook); err != nil {
		t.Fatal(err)
	}
	if err := v.Set("llm/openai/api_key", llmAPIKey); err != nil {
		t.Fatal(err)
	}

	// Verify 0600 file permissions and zero plaintext leakage on disk.
	info, err := os.Stat(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected vault file mode 0600, got %04o", perm)
	}

	rawBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"super-secret-key-material",
		"secretWebhookTokenValue",
		"UltraSecretOpenAIKeyValue",
		"targets/host-01/ssh_key",
	} {
		if bytes.Contains(rawBytes, []byte(secret)) {
			t.Fatalf("plaintext secret or key %q leaked into on-disk vault file", secret)
		}
	}

	// Re-open with right passphrase and verify round-trip values.
	reopened, err := OpenVault(vaultPath, masterPass)
	if err != nil {
		t.Fatalf("OpenVault reopen failed: %v", err)
	}
	gotSSH, err := reopened.Get("targets/host-01/ssh_key")
	if err != nil || gotSSH != sshKey {
		t.Fatalf("SSH key mismatch after reopen: err=%v", err)
	}
	keys := reopened.ListKeys()
	if len(keys) != 3 {
		t.Fatalf("expected 3 keys, got %v", keys)
	}

	if err := reopened.Delete("notifiers/discord/webhook"); err != nil {
		t.Fatal(err)
	}
	if reopened.Has("notifiers/discord/webhook") {
		t.Fatal("deleted key still present")
	}

	// Wrong passphrase must fail authentication.
	if _, err := OpenVault(vaultPath, "wrong-passphrase"); !errors.Is(err, ErrVaultDecryptFailed) {
		t.Fatalf("expected ErrVaultDecryptFailed on wrong passphrase, got: %v", err)
	}

	// Tamper with AAD-protected KDF header metadata -> must fail authentication.
	rawAfterDelete, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var env vaultEnvelope
	if err := json.Unmarshal(rawAfterDelete, &env); err != nil {
		t.Fatal(err)
	}
	env.Version = 1
	// Flip one character in ciphertext
	flipped := []byte(env.Ciphertext)
	if flipped[0] == 'A' {
		flipped[0] = 'B'
	} else {
		flipped[0] = 'A'
	}
	env.Ciphertext = string(flipped)
	tamperedBytes, _ := json.Marshal(env)
	tamperedPath := filepath.Join(dir, "tampered.enc")
	if err := os.WriteFile(tamperedPath, tamperedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenVault(tamperedPath, masterPass); !errors.Is(err, ErrVaultDecryptFailed) {
		t.Fatalf("expected ErrVaultDecryptFailed on tampered ciphertext, got: %v", err)
	}
}

func TestVaultBlobEncryptionAndConcurrency(t *testing.T) {
	v, err := OpenVault(filepath.Join(t.TempDir(), "vault.enc"), "master-key", WithArgon2Params(fastTestKDF))
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			aad := []byte("session")
			pt := []byte("IP_PUB_01=203.0.113.42")
			blob, err := v.EncryptBlob(pt, aad)
			if err != nil {
				t.Errorf("EncryptBlob failed: %v", err)
				return
			}
			dec, err := v.DecryptBlob(blob, aad)
			if err != nil || !bytes.Equal(dec, pt) {
				t.Errorf("DecryptBlob mismatch: err=%v", err)
			}
			if _, err := v.DecryptBlob(blob, []byte("wrong-aad")); !errors.Is(err, ErrVaultDecryptFailed) {
				t.Errorf("expected AAD mismatch failure, got %v", err)
			}
		}(i)
	}
	wg.Wait()
}

func TestAuditLedgerHashChainAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "audit_ledger.jsonl")

	ledger, err := OpenLedger(ledgerPath)
	if err != nil {
		t.Fatalf("OpenLedger failed: %v", err)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("empty ledger Verify failed: %v", err)
	}

	e1, err := ledger.Append("trap.bundle.generated", "cli", "host-01", map[string]string{"traps": "3"})
	if err != nil {
		t.Fatal(err)
	}
	e2, err := ledger.Append("finding.accepted", "user:alice", "7f3e2a91", map[string]string{"expires": "2027-01-08"})
	if err != nil {
		t.Fatal(err)
	}
	e3, err := ledger.Append("remediation.rendered", "cli", "host-02", map[string]string{"template": "ZT-02/close-port"})
	if err != nil {
		t.Fatal(err)
	}

	if e1.Seq != 1 || e1.PrevHash != GenesisPrevHash {
		t.Fatalf("unexpected genesis entry: %+v", e1)
	}
	if e2.Seq != 2 || e2.PrevHash != e1.Hash {
		t.Fatalf("broken link e1->e2: %+v", e2)
	}
	if e3.Seq != 3 || e3.PrevHash != e2.Hash {
		t.Fatalf("broken link e2->e3: %+v", e3)
	}

	entries, err := ledger.List()
	if err != nil || len(entries) != 3 {
		t.Fatalf("List failed: len=%d err=%v", len(entries), err)
	}
	if err := ledger.VerifyExpectingHead(3, e3.Hash); err != nil {
		t.Fatalf("VerifyExpectingHead failed: %v", err)
	}

	origBytes, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(origBytes)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSONL lines, got %d", len(lines))
	}

	// Attack 1: Modify field content in entry #2 without updating chain.
	modifiedLine2 := strings.Replace(lines[1], "user:alice", "user:mallory", 1)
	tamperedEditPath := filepath.Join(dir, "tampered_edit.jsonl")
	_ = os.WriteFile(tamperedEditPath, []byte(strings.Join([]string{lines[0], modifiedLine2, lines[2]}, "\n")+"\n"), 0o600)
	if _, err := OpenLedger(tamperedEditPath); !errors.Is(err, ErrLedgerTampered) {
		t.Fatalf("expected ErrLedgerTampered on edited entry, got: %v", err)
	}

	// Attack 2: Delete middle entry (#2).
	tamperedDeleteMid := filepath.Join(dir, "tampered_del_mid.jsonl")
	_ = os.WriteFile(tamperedDeleteMid, []byte(strings.Join([]string{lines[0], lines[2]}, "\n")+"\n"), 0o600)
	if _, err := OpenLedger(tamperedDeleteMid); !errors.Is(err, ErrLedgerTampered) {
		t.Fatalf("expected ErrLedgerTampered on deleted middle entry, got: %v", err)
	}

	// Attack 3: Delete genesis entry (#1).
	tamperedDeleteFirst := filepath.Join(dir, "tampered_del_first.jsonl")
	_ = os.WriteFile(tamperedDeleteFirst, []byte(strings.Join([]string{lines[1], lines[2]}, "\n")+"\n"), 0o600)
	if _, err := OpenLedger(tamperedDeleteFirst); !errors.Is(err, ErrLedgerTampered) {
		t.Fatalf("expected ErrLedgerTampered on deleted genesis entry, got: %v", err)
	}

	// Attack 4: Truncate tail entry (#3) when checkpoint is known.
	tamperedTruncPath := filepath.Join(dir, "tampered_trunc.jsonl")
	_ = os.WriteFile(tamperedTruncPath, []byte(strings.Join([]string{lines[0], lines[1]}, "\n")+"\n"), 0o600)
	truncLedger, err := OpenLedger(tamperedTruncPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := truncLedger.VerifyExpectingHead(3, e3.Hash); !errors.Is(err, ErrLedgerTampered) {
		t.Fatalf("expected ErrLedgerTampered on tail truncation vs checkpoint, got: %v", err)
	}
}

// Two parts of KYUU hold the same vault open. Neither may drop what the other stored.
func TestVaultKeepsWhatOthersStored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.enc")
	first, err := OpenVault(path, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	second, err := OpenVault(path, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(first.Set("a", "1"), second.Set("b", "2"), first.Set("c", "3")); err != nil {
		t.Fatal(err)
	}
	last, err := OpenVault(path, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(last.ListKeys(), " "); got != "a b c" {
		t.Errorf("keys = %q", got)
	}
}
