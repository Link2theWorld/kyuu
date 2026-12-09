package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

// Default `kyuu trap listen` addresses. Loopback until the operator exposes them.
const (
	DefaultTrapListenPostgres = "127.0.0.1:5432"
	DefaultTrapListenSMTP     = "127.0.0.1:2525"
)

// TrapListenOptions configures `kyuu trap listen`.
type TrapListenOptions struct {
	PostgresAddr string // listen address or "off" (default traps.protocol_listener.postgres_addr, then 127.0.0.1:5432)
	SMTPAddr     string // listen address or "off" (default traps.protocol_listener.smtp_addr, then 127.0.0.1:2525)
	MaxConns     int    // concurrent connection cap (default traps.protocol_listener.max_conns, then 32)
	DailyBytes   int64  // bytes read per UTC day (default traps.protocol_listener.daily_bytes, then 8 MiB)
	ReadyCh      chan<- TrapListenAddrs
}

// TrapListenAddrs reports the bound listener addresses ("" when disabled).
type TrapListenAddrs struct {
	Postgres string
	SMTP     string
}

// RunTrapListen answers Postgres and SMTP decoy logins until ctx is done. A decoy login goes through the
// trap pipeline (INTRUSION alert for internal decoys); other logins are recorded as recon only.
// The listener itself opens no connections; alerts use the configured notifiers, as in kyuu serve.
func RunTrapListen(ctx context.Context, g GlobalOptions, opts TrapListenOptions) error {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return err
	}
	pl := cfg.Traps.ProtocolListener
	pgAddr := trapListenAddr(opts.PostgresAddr, pl.PostgresAddr, DefaultTrapListenPostgres)
	smtpAddr := trapListenAddr(opts.SMTPAddr, pl.SMTPAddr, DefaultTrapListenSMTP)
	if pgAddr == "" && smtpAddr == "" {
		return errors.New("app: kyuu trap listen needs --postgres or --smtp")
	}
	maxConns := opts.MaxConns
	if maxConns <= 0 {
		maxConns = pl.MaxConns
	}
	dailyBytes := opts.DailyBytes
	if dailyBytes <= 0 {
		dailyBytes = pl.DailyBytes
	}

	vault, err := OpenVaultIfNeeded(g, cfg, false)
	if err != nil {
		return err
	}
	hmacSecret := resolveCanaryHMACSecret(cfg, vault)

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	reg, cleanupIntel, err := BuildRegistry(cfg, vault, g.HTTPClient, g.ExtraPlugins)
	if err != nil {
		return err
	}
	defer cleanupIntel()

	var explainer *llm.Explainer
	if cfg.LLM.Enabled() {
		llmClient, err := llm.NewClient(cfg.LLM, vault, g.HTTPClient)
		if err != nil {
			return err
		}
		explainer = llm.NewExplainer(llm.ExplainerConfig{LLM: cfg.LLM, Client: llmClient, Store: st, Vault: vault, Registry: reg})
	}

	var outMu sync.Mutex
	writeOut := func(line string) {
		outMu.Lock()
		defer outMu.Unlock()
		_, _ = fmt.Fprintln(g.stdout(), line)
	}
	receiver, err := traps.NewReceiver(traps.ReceiverConfig{
		Store:    st,
		Registry: reg,
		Notifiers: []core.Notifier{&intrusionEnrichingNotifier{
			explainer: explainer,
			renderer:  NewRenderer(g, false),
			out:       writeOut,
			inner:     reg.Notifiers(),
			nowFn:     g.Now,
		}},
		MinimalDetail: cfg.Notifiers.MinimalDetail,
		HMACSecret:    hmacSecret,
		Now:           g.Now,
	})
	if err != nil {
		return err
	}
	listener, err := traps.NewProtocolListener(traps.ListenerConfig{
		Receiver:   receiver,
		MaxConns:   maxConns,
		DailyBytes: dailyBytes,
	})
	if err != nil {
		return err
	}

	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 2)
	start := func(addr string, serve func(context.Context, net.Listener) error) (string, error) {
		if addr == "" {
			return "", nil
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return "", fmt.Errorf("app: listen on %s: %w", addr, err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			errCh <- serve(ctx, ln)
		}()
		return ln.Addr().String(), nil
	}
	var addrs TrapListenAddrs
	if addrs.Postgres, err = start(pgAddr, listener.ServePostgres); err != nil {
		return err
	}
	if addrs.SMTP, err = start(smtpAddr, listener.ServeSMTP); err != nil {
		return err
	}
	if opts.ReadyCh != nil {
		select {
		case opts.ReadyCh <- addrs:
		default:
		}
	}

	parts := []string{" KYUU trap listen"}
	if addrs.Postgres != "" {
		parts = append(parts, "postgres "+addrs.Postgres)
	}
	if addrs.SMTP != "" {
		parts = append(parts, "smtp "+addrs.SMTP)
	}
	writeOut(strings.Join(parts, " · "))
	writeOut(decoyEndpointsLine(ctx, st))
	if len(hmacSecret) == 0 {
		writeOut(" No canary HMAC secret · per-source values do not match")
	}

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}

func trapListenAddr(flagValue, configValue, fallback string) string {
	addr := strings.TrimSpace(flagValue)
	if addr == "" {
		addr = strings.TrimSpace(configValue)
	}
	if addr == "" {
		addr = fallback
	}
	if strings.EqualFold(addr, "off") {
		return ""
	}
	return addr
}

// decoyEndpointsLine lists the Postgres and SMTP endpoints written into active decoys.
func decoyEndpointsLine(ctx context.Context, st *store.Store) string {
	active, err := st.ListTraps(ctx, "", true)
	if err != nil {
		return " Decoys · unknown"
	}
	seen := make(map[string]bool)
	var parts []string
	add := func(kind, endpoint string) {
		key := kind + " " + strings.ReplaceAll(strings.TrimSpace(endpoint), ".", "[.]")
		if strings.TrimSpace(endpoint) == "" || seen[key] {
			return
		}
		seen[key] = true
		parts = append(parts, key)
	}
	for _, t := range active {
		for _, kind := range traps.ProtocolSelfTestKinds(t) {
			add(kind, t.Metadata[kind+"_endpoint"])
		}
		if host := strings.TrimSpace(t.Metadata["listener_host"]); host != "" && t.Metadata["per_source_values"] == "true" {
			add(traps.ValueKindPostgres, net.JoinHostPort(host, t.Metadata["postgres_port"]))
			add(traps.ValueKindSMTP, net.JoinHostPort(host, t.Metadata["smtp_port"]))
		}
	}
	if len(parts) == 0 {
		return " Decoys · none issued · kyuu trap plan --callback-mode protocol_listener"
	}
	const maxShown = 6
	if len(parts) > maxShown {
		parts = append(parts[:maxShown], fmt.Sprintf("%d more", len(parts)-maxShown))
	}
	return " Decoys · " + strings.Join(parts, " · ")
}

// trapDecoyParams maps config traps.* and the callback mode to per-plugin TrapSpec defaults.
// protocol_listener mode points Postgres and SMTP values at the callback host unless
// traps.protocol_listener.public_host is set.
func trapDecoyParams(cfg *core.Config, mode traps.CallbackMode, callbackURL string) (map[string]map[string]string, error) {
	tc := cfg.Traps
	d := traps.DecoyDefaults{
		ValueKinds:      tc.ValueKinds,
		ProxyRoutes:     tc.ProxyRoutes,
		PerSourceValues: tc.PerSourceValues,
		ListenerHost:    strings.TrimSpace(tc.ProtocolListener.PublicHost),
		PostgresPort:    tc.ProtocolListener.PostgresPort,
		SMTPPort:        tc.ProtocolListener.SMTPPort,
	}
	if d.ListenerHost == "" && mode == traps.CallbackModeProtocolListener {
		if u, err := url.Parse(callbackURL); err == nil {
			d.ListenerHost = u.Hostname()
		}
	}
	if d.PerSourceValues && mode != traps.CallbackModeDirectServe && mode != traps.CallbackModeProtocolListener {
		return nil, fmt.Errorf("app: traps.per_source_values needs --callback-mode direct_serve or protocol_listener, not %s", mode)
	}
	return d.SpecParams()
}

// printTrapValueLines lists the value kinds written into a decoy, for `kyuu trap plan`.
func printTrapValueLines(out io.Writer, t core.IssuedTrap) {
	if kinds := strings.TrimSpace(t.Metadata["value_kinds"]); kinds != "" {
		_, _ = fmt.Fprintf(out, "    Values    %s\n", strings.ReplaceAll(kinds, ",", ", "))
	}
	labels := map[string]string{traps.ValueKindPostgres: "Postgres", traps.ValueKindSMTP: "SMTP"}
	for _, kind := range traps.ProtocolSelfTestKinds(t) {
		if endpoint := strings.TrimSpace(t.Metadata[kind+"_endpoint"]); endpoint != "" {
			_, _ = fmt.Fprintf(out, "    %-9s %s · kyuu trap listen\n", labels[kind], strings.ReplaceAll(endpoint, ".", "[.]"))
		}
	}
	if t.Metadata["per_source_values"] == "true" {
		_, _ = fmt.Fprintln(out, "    Values    per source network")
	}
}
