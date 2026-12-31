package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// configPoll is how often kyuu serve looks at kyuu.yaml. The tests wait less.
var configPoll = time.Second

// serveConfig is a config to serve with, and the passphrase of its vault.
type serveConfig struct {
	cfg        *core.Config
	passphrase string
	read       fileVersion // of kyuu.yaml, when configWatch found it
	restore    *restore    // it takes the place of the data before serve starts again
}

// serveRun connects RunServe with one run of serve.
type serveRun struct {
	watch *configWatch                   // its own, because the one of an earlier run can still be at work
	ready func(addr, consoleAddr string) // serve answers at these addresses
	next  *serveConfig                   // set when serve ended to start again with another config
}

// configWatch waits for a kyuu.yaml that changes what kyuu serve audits: while the console is open, kyuu init adds
// servers and trusted login keys to it. Every other change waits until serve starts again.
type configWatch struct {
	load func(GlobalOptions) (*core.Config, error)
	uses string      // what the running serve audits, see auditsOf
	read fileVersion // the version of the file that was looked at last
}

type fileVersion struct {
	changed time.Time
	size    int64
}

func versionOf(path string) (v fileVersion) {
	if info, err := os.Stat(path); err == nil {
		v = fileVersion{info.ModTime(), info.Size()}
	}
	return v
}

// auditsOf describes what serve audits with cfg: the servers, login keys, and Cloudflare settings.
func auditsOf(cfg *core.Config) string {
	raw, _ := json.Marshal([]any{hasAuditSources(cfg), cfg.Targets, cfg.Trust, cfg.Cloudflare})
	return string(raw)
}

// next returns the first config that audits something else. asks tells when the terminal begins and ends to ask for
// the passphrase of its vault, which it does not when somebody typed it on the page. It returns nil when ctx is done.
func (w *configWatch) next(ctx context.Context, g GlobalOptions, key *vaultKey, say func(string), asks func(bool)) *serveConfig {
	path := g.configFile()
	last := versionOf(path)
	tick := time.NewTicker(configPoll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		now := versionOf(path)
		writing := now != last
		last = now
		if writing || now == w.read {
			continue
		}
		w.read = now
		cfg, err := w.load(g)
		if err == nil && (!hasAuditSources(cfg) || auditsOf(cfg) == w.uses) {
			continue // a file without servers is one that somebody has just emptied to write it
		}
		if err == nil {
			say(fmt.Sprintf(" KYUU serve · %s has other servers or login keys", filepath.Base(path)))
			g.Passphrase = firstNonEmpty(key.known(), g.Passphrase)
			var pass string
			if pass, err = unlock(g, cfg, say, asks); err == nil {
				return &serveConfig{cfg: cfg, passphrase: pass, read: now}
			}
		}
		say(configNotUsed(g, err))
	}
}

func configNotUsed(g GlobalOptions, err error) string {
	return fmt.Sprintf(" KYUU serve · %s not used · %s", filepath.Base(g.configFile()), core.SanitizeUntrustedText(err.Error(), 240))
}

// unlock returns the passphrase that opens the vault of cfg. The terminal asks for it until it is right.
func unlock(g GlobalOptions, cfg *core.Config, say func(string), asks func(bool)) (string, error) {
	asking := knownPassphrase(g, cfg.Storage.VaultPath) == "" && canAsk(g)
	if asking {
		asks(true)
		defer asks(false)
	} else {
		g.NonInteractive = true
	}
	for {
		_, pass, err := openVaultIfNeeded(g, cfg, false)
		if !asking || !errors.Is(err, security.ErrVaultDecryptFailed) {
			return firstNonEmpty(pass, g.Passphrase), err
		}
		say(" KYUU serve · " + err.Error())
	}
}

// canAsk reports whether the terminal can ask for something while serve runs. The system stops a process in the
// background that reads from its terminal.
func canAsk(g GlobalOptions) bool {
	f, isFile := g.stdin().(*os.File)
	return !g.NonInteractive && !g.JSON && isReaderTTY(g.stdin()) && (!isFile || inForeground(f))
}
