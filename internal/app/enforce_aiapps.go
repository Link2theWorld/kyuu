package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/aiapps"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	aiAppsDriverName      = "aiapps"
	aiAppsBackupDirName   = "backups"
	aiAppsBackupAADPrefix = "kyuu-enforcement-ai-app-backup:"
)

// aiAppsDriver carries out enforcement.ai_apps actions through the Open WebUI and LiteLLM admin APIs.
// Open WebUI backups hold tool source and valves, so they are sealed with the vault key into files under
// backupDir; receipts carry only the file reference.
type aiAppsDriver struct {
	apps      map[string]core.EnforcementAIApp
	vault     *security.Vault
	backupDir string
}

var _ containment.AIAppDriver = (*aiAppsDriver)(nil)

func newAIAppsEnforcementDriver(apps []core.EnforcementAIApp, vault *security.Vault, _ *http.Client, backupDir string) (containment.AIAppDriver, error) {
	m := make(map[string]core.EnforcementAIApp, len(apps))
	for _, a := range apps {
		m[strings.TrimSpace(a.ID)] = a
	}
	return &aiAppsDriver{apps: m, vault: vault, backupDir: backupDir}, nil
}

func (d *aiAppsDriver) Name() string { return aiAppsDriverName }

func (d *aiAppsDriver) clientConfig(id, wantType string) (aiapps.Config, error) {
	a, ok := d.apps[strings.TrimSpace(id)]
	if !ok {
		return aiapps.Config{}, fmt.Errorf("app: enforcement.ai_apps has no entry %q", id)
	}
	if strings.TrimSpace(a.Type) != wantType {
		return aiapps.Config{}, fmt.Errorf("app: enforcement.ai_apps %q is %s, not %s", id, a.Type, wantType)
	}
	if d.vault == nil {
		return aiapps.Config{}, errors.New("app: the vault is not open; enforcement.ai_apps needs api_key_vault_ref")
	}
	key, err := d.vault.Get(a.APIKeyVaultRef)
	if err != nil {
		return aiapps.Config{}, err
	}
	return aiapps.Config{BaseURL: a.BaseURL, APIKey: key, CACertPath: a.CACertPath}, nil
}

func (d *aiAppsDriver) receipt(targetID, app string) containment.DriverReceipt {
	return containment.DriverReceipt{Driver: aiAppsDriverName, Target: targetID, Metadata: map[string]string{"app": app}}
}

// DisableChatUIItem switches off or removes an Open WebUI tool or function. A partial write is undone
// before the error is returned.
func (d *aiAppsDriver) DisableChatUIItem(ctx context.Context, spec containment.ChatUIItemSpec) (containment.DriverReceipt, error) {
	cfg, err := d.clientConfig(spec.App, core.EnforcementAppOpenWebUI)
	if err != nil {
		return containment.DriverReceipt{}, err
	}
	c, err := aiapps.NewOpenWebUI(cfg)
	if err != nil {
		return containment.DriverReceipt{}, err
	}
	b, err := c.DisableItem(ctx, spec.ItemType, spec.ItemID)
	if err != nil {
		if b.ID != "" {
			return containment.DriverReceipt{}, d.undoPartial(ctx, c, spec, b, err)
		}
		return containment.DriverReceipt{}, err
	}
	r := d.receipt(spec.TargetID, spec.App)
	r.Metadata["item_type"] = b.ItemType
	r.Metadata["method"] = b.Method
	r.Metadata["changed"] = strconv.FormatBool(b.Changed)
	r.Metadata["was_active"] = strconv.FormatBool(b.WasActive)
	if !b.Changed {
		return r, nil
	}
	ref, serr := d.saveBackup(spec, b)
	if serr != nil {
		if rerr := c.RestoreItem(ctx, b); rerr != nil {
			return containment.DriverReceipt{}, fmt.Errorf("app: keep Open WebUI backup: %v; undo failed: %w", serr, rerr)
		}
		return containment.DriverReceipt{}, fmt.Errorf("app: keep Open WebUI backup: %w", serr)
	}
	r.Metadata["backup_ref"] = ref
	return r, nil
}

func (d *aiAppsDriver) undoPartial(ctx context.Context, c *aiapps.OpenWebUI, spec containment.ChatUIItemSpec, b aiapps.Backup, cause error) error {
	rerr := c.RestoreItem(ctx, b)
	if rerr == nil {
		return cause
	}
	ref, serr := d.saveBackup(spec, b)
	if serr != nil {
		return fmt.Errorf("%w; undo failed: %v; backup not kept: %v", cause, rerr, serr)
	}
	return fmt.Errorf("%w; undo failed: %v; backup kept as %s", cause, rerr, ref)
}

// RestoreChatUIItem puts the item back from its sealed backup and removes the backup file.
func (d *aiAppsDriver) RestoreChatUIItem(ctx context.Context, spec containment.ChatUIItemSpec, receipt containment.DriverReceipt) error {
	if receipt.Metadata["changed"] == "false" {
		return nil
	}
	ref := receipt.Metadata["backup_ref"]
	if ref == "" {
		return errors.New("app: the receipt names no Open WebUI backup")
	}
	cfg, err := d.clientConfig(spec.App, core.EnforcementAppOpenWebUI)
	if err != nil {
		return err
	}
	b, err := d.loadBackup(ref)
	if err != nil {
		return err
	}
	c, err := aiapps.NewOpenWebUI(cfg)
	if err != nil {
		return err
	}
	if err := c.RestoreItem(ctx, b); err != nil {
		return err
	}
	if err := os.Remove(d.backupPath(ref)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("app: remove Open WebUI backup %s: %w", ref, err)
	}
	return nil
}

// BlockGatewayKey blocks a LiteLLM virtual key named by its stored hash or by the 16-hex fingerprint
// forensics records. A block that was sent but not confirmed is undone before the error is returned.
func (d *aiAppsDriver) BlockGatewayKey(ctx context.Context, spec containment.GatewayKeySpec) (containment.DriverReceipt, error) {
	c, err := d.liteLLM(spec.App)
	if err != nil {
		return containment.DriverReceipt{}, err
	}
	h, err := resolveGatewayKeyHash(ctx, c, spec.TokenHash)
	if err != nil {
		return containment.DriverReceipt{}, err
	}
	st, err := c.BlockKey(ctx, h)
	if err != nil {
		if st.TokenHash != "" && !st.WasBlocked {
			if uerr := c.UnblockKey(ctx, h); uerr != nil {
				return containment.DriverReceipt{}, fmt.Errorf("%w; undo failed: %v", err, uerr)
			}
		}
		return containment.DriverReceipt{}, err
	}
	r := d.receipt(spec.TargetID, spec.App)
	r.Metadata["key_fingerprint"] = aiapps.KeyFingerprint(h)
	r.Metadata["was_blocked"] = strconv.FormatBool(st.WasBlocked)
	return r, nil
}

// UnblockGatewayKey unblocks the key unless it was already blocked before KYUU acted.
func (d *aiAppsDriver) UnblockGatewayKey(ctx context.Context, spec containment.GatewayKeySpec, receipt containment.DriverReceipt) error {
	if receipt.Metadata["was_blocked"] == "true" {
		return nil
	}
	c, err := d.liteLLM(spec.App)
	if err != nil {
		return err
	}
	h, err := resolveGatewayKeyHash(ctx, c, spec.TokenHash)
	if errors.Is(err, aiapps.ErrNotFound) {
		return nil // the key no longer exists
	}
	if err != nil {
		return err
	}
	return c.UnblockKey(ctx, h)
}

func (d *aiAppsDriver) liteLLM(app string) (*aiapps.LiteLLM, error) {
	cfg, err := d.clientConfig(app, core.EnforcementAppLiteLLM)
	if err != nil {
		return nil, err
	}
	return aiapps.NewLiteLLM(cfg)
}

func resolveGatewayKeyHash(ctx context.Context, c *aiapps.LiteLLM, tokenHash string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(tokenHash))
	if len(h) == 16 {
		return c.FindKeyByFingerprint(ctx, h)
	}
	return h, nil
}

func (d *aiAppsDriver) backupPath(ref string) string {
	return filepath.Join(d.backupDir, ref+".enc")
}

// saveBackup seals b with the vault key into a 0600 file and returns its reference.
func (d *aiAppsDriver) saveBackup(spec containment.ChatUIItemSpec, b aiapps.Backup) (string, error) {
	if d.vault == nil {
		return "", errors.New("app: the vault is not open")
	}
	if strings.TrimSpace(d.backupDir) == "" {
		return "", errors.New("app: no backup directory")
	}
	plain, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(spec.App + "\x00" + b.ItemType + "\x00" + b.ID + "\x00" + b.TakenAt.String()))
	ref := "owui-" + hex.EncodeToString(sum[:12])
	sealed, err := d.vault.EncryptBlob(plain, []byte(aiAppsBackupAADPrefix+ref))
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(d.backupDir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(d.backupDir, ref+".tmp-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(sealed); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, d.backupPath(ref)); err != nil {
		return "", err
	}
	return ref, nil
}

func (d *aiAppsDriver) loadBackup(ref string) (aiapps.Backup, error) {
	var b aiapps.Backup
	if !strings.HasPrefix(ref, "owui-") || len(ref) != len("owui-")+24 || strings.Trim(ref[len("owui-"):], "0123456789abcdef") != "" {
		return b, fmt.Errorf("app: invalid Open WebUI backup reference %q", ref)
	}
	if d.vault == nil {
		return b, errors.New("app: the vault is not open")
	}
	sealed, err := os.ReadFile(d.backupPath(ref))
	if err != nil {
		return b, fmt.Errorf("app: read Open WebUI backup %s: %w", ref, err)
	}
	plain, err := d.vault.DecryptBlob(sealed, []byte(aiAppsBackupAADPrefix+ref))
	if err != nil {
		return b, fmt.Errorf("app: open Open WebUI backup %s: %w", ref, err)
	}
	if err := json.Unmarshal(plain, &b); err != nil {
		return b, fmt.Errorf("app: decode Open WebUI backup %s: %w", ref, err)
	}
	return b, nil
}
