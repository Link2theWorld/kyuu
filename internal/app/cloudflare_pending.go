package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func pendingWAFDir(cfg *core.Config) string {
	return filepath.Join(filepath.Dir(cfg.Storage.DBPath), "cloudflare_pending")
}

func pendingWAFPath(cfg *core.Config, rule cloudflare.WAFAppliedRule) string {
	subject := rule.ZoneID
	if rule.ListID != "" {
		subject = rule.ListAccountID + "/" + rule.ListID + "/" + rule.SourceIP
	}
	key := core.ComputeFingerprint("cloudflare.pending", string(rule.Action), subject)
	return filepath.Join(pendingWAFDir(cfg), key+".json")
}

func writePendingWAFRule(cfg *core.Config, rule cloudflare.WAFAppliedRule, create bool) error {
	dir := pendingWAFDir(cfg)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	writeErr := json.NewEncoder(f).Encode(rule)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	path := pendingWAFPath(cfg, rule)
	if !create {
		if err := os.Rename(f.Name(), path); err != nil {
			return err
		}
	} else if err := os.Link(f.Name(), path); errors.Is(err, os.ErrExist) {
		return errors.New("app: Cloudflare mitigation already tracked; revoke it before applying another")
	} else if err != nil {
		return err
	}
	if err := syncPendingWAFDirectory(dir); err != nil {
		return err
	}
	if create {
		return syncPendingWAFDirectory(filepath.Dir(dir))
	}
	return nil
}

func syncPendingWAFDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func readPendingWAFRule(path string) (cloudflare.WAFAppliedRule, error) {
	var rule cloudflare.WAFAppliedRule
	raw, err := os.ReadFile(path)
	if err != nil {
		return rule, err
	}
	if err := json.Unmarshal(raw, &rule); err != nil {
		return rule, fmt.Errorf("app: parse Cloudflare mitigation state %s: %w", filepath.Base(path), err)
	}
	return rule, nil
}

func currentPendingWAFRule(cfg *core.Config, rule cloudflare.WAFAppliedRule) (cloudflare.WAFAppliedRule, error) {
	current, err := readPendingWAFRule(pendingWAFPath(cfg, rule))
	if errors.Is(err, os.ErrNotExist) || err == nil && current.RequestID != rule.RequestID {
		return cloudflare.WAFAppliedRule{}, nil
	}
	return current, err
}

func deletePendingWAFRule(cfg *core.Config, rule cloudflare.WAFAppliedRule) error {
	current, err := currentPendingWAFRule(cfg, rule)
	if err != nil || current.RequestID == "" {
		return err
	}
	err = os.Remove(pendingWAFPath(cfg, rule))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func withPendingWAFMutation(ctx context.Context, cfg *core.Config, fn func() error) error {
	dir, err := filepath.Abs(pendingWAFDir(cfg))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	uri := url.URL{Scheme: "file", Path: filepath.ToSlash(filepath.Join(dir, "lock.db"))}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout = 5000"); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	defer conn.ExecContext(context.Background(), "ROLLBACK")
	return fn()
}

// loadPendingWAFRules returns the rules that it can read together with the errors of the others.
func loadPendingWAFRules(cfg *core.Config) ([]cloudflare.WAFAppliedRule, error) {
	dir := pendingWAFDir(cfg)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rules []cloudflare.WAFAppliedRule
	var failures []error
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		rule, err := readPendingWAFRule(filepath.Join(dir, entry.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}
		rules = append(rules, rule)
	}
	return rules, errors.Join(failures...)
}
