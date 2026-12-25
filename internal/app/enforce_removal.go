package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
)

// What takes a block away has to work when little else does: without the vault, with a broken audit ledger, a kyuu.yaml
// that cannot be read, or records that cannot be opened. Each of these is said, and the rest goes on.

// stateWAFSettings holds the removalSettings.
const stateWAFSettings = "waf_settings"

// removalSettings is what taking a WAF rule away needs from kyuu.yaml. It is kept with the records, so that a rule also
// ends after somebody has deleted that part of the file. Of a secret it has the name only.
type removalSettings struct {
	APIBaseURL string              `json:"api_base_url,omitempty"`
	WAF        *core.CloudflareWAF `json:"waf,omitempty"`
	LocalWAF   core.LocalWAFConfig `json:"local_waf,omitzero"`
}

// rememberWAF stores the settings with which rules are written, and returns cfg with the last ones where it has none any
// more. Those serve to remove rules: they are not enabled.
func rememberWAF(ctx context.Context, st *store.Store, cfg *core.Config) *core.Config {
	raw, err := st.EnforcementState(ctx, stateWAFSettings)
	if err != nil {
		return cfg
	}
	var last removalSettings
	_ = json.Unmarshal([]byte(raw), &last)
	now, next := last, *cfg
	if waf := cfg.Cloudflare.WAF; waf.Enabled {
		now.APIBaseURL, now.WAF = cfg.Cloudflare.APIBaseURL, &waf
	} else if waf.ZoneID == "" && last.WAF != nil {
		next.Cloudflare.APIBaseURL, next.Cloudflare.WAF = last.APIBaseURL, *last.WAF
		next.Cloudflare.WAF.Enabled = false
	}
	if waf := cfg.Enforcement.LocalWAF; waf.Enabled {
		now.LocalWAF = waf
	} else if !waf.Configured() {
		next.Enforcement.LocalWAF = last.LocalWAF
		next.Enforcement.LocalWAF.Enabled = false
	}
	if stored, err := json.Marshal(now); err == nil && string(stored) != raw && string(stored) != "{}" {
		_ = st.SetEnforcementState(ctx, stateWAFSettings, string(stored))
	}
	return &next
}

// brokenLedger says that the chain of the audit ledger is broken and what KYUU does then, or nothing.
func brokenLedger(l *security.Ledger) string {
	err := l.Verify()
	if err == nil {
		return ""
	}
	line := " Audit ledger · " + core.SanitizeUntrustedText(err.Error(), 200)
	if errors.Is(err, security.ErrLedgerTampered) {
		line += "\n KYUU blocks nothing new until it is repaired. What it takes away is recorded in " + l.RecoveryPath()
	}
	return line + "\n"
}

// openToRemove is openEnforcement for commands that only take something away. trouble is what could not be opened. It
// returns no runtime when there are no records to go by.
func openToRemove(g GlobalOptions, opts EnforceOptions) (rt *enforcementRuntime, cfg *core.Config, trouble []string) {
	note := func(what string, err error) {
		trouble = append(trouble, what+": "+core.SanitizeUntrustedText(err.Error(), 240))
	}
	cfg, err := loadOptionalConfig(g)
	if err != nil {
		note("The configuration was not read", err)
		d := core.DefaultConfig()
		d.ApplyDefaults()
		cfg = &d
		if _, err := os.Stat(cfg.Storage.DBPath); err != nil {
			note("The records were not found", err)
			return nil, cfg, trouble
		}
	}
	vault, err := OpenVaultIfNeeded(g, cfg, false)
	if err != nil {
		note("The vault was not opened", err)
	}
	if rt, err = newEnforcementRuntime(g, cfg, enforcementOptions{Vault: vault, Host: opts.Host, Removing: true}); err != nil {
		note("The records were not opened", err)
		return nil, cfg, trouble
	}
	for _, err := range rt.missing {
		note("Not opened", err)
	}
	return rt, cfg, trouble
}

// clearServers removes every rule of KYUU from servers without the records, which cannot be opened. Rules at Cloudflare
// and in a proxy stay.
func clearServers(ctx context.Context, host containment.HostChannel, servers []string) (rep EnforceOffReport) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, server := range servers {
		if !host.Available(server) {
			continue
		}
		wg.Go(func() {
			rc, err := host.Enforce(ctx, server, containment.EnforceRequest{Op: containment.EnforceOff})
			if err == nil && !rc.OK() {
				err = errors.New(firstNonEmpty(rc.Error, "the server refused"))
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				rep.Errors = append(rep.Errors, server+": "+err.Error())
				return
			}
			rep.Cleared = append(rep.Cleared, server)
		})
	}
	wg.Wait()
	slices.Sort(rep.Cleared)
	slices.Sort(rep.Errors)
	return rep
}

func thisMachine() string { return target.Spec{Kind: target.KindLocal, LocalPath: "/"}.Slug() }

const stopRequest = `printf 'KYUU-ENFORCE/1\nop=off\nend\n' | `

// stopByHand names the commands that remove the rules of KYUU from the servers that were not cleared.
func stopByHand(cfg *core.Config, cleared []string) string {
	var ssh []string
	here := false
	for _, t := range cfg.Targets {
		switch {
		case slices.Contains(cleared, t.ID):
		case t.EnforceChannelConfigured():
			ssh = append(ssh, t.ID)
		case t.Type == core.TargetTypeLocal:
			here = true
		}
	}
	var b strings.Builder
	if len(ssh) > 0 {
		fmt.Fprintf(&b, " By hand, as root on %s:\n   %s/usr/local/sbin/kyuu-enforce\n", strings.Join(ssh, ", "), stopRequest)
	}
	if here {
		fmt.Fprintf(&b, " By hand on this machine, in the directory of KYUU:\n   %ssudo sh .kyuu/scripts/%s\n", stopRequest, enforceScriptName)
	}
	return b.String()
}
