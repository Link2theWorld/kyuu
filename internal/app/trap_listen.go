package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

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
// It runs no enforcement: direct blocking is owned by kyuu serve, which answers the same logins with
// --postgres and --smtp.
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
	hmacSecret, err := canaryHMACSecret(cfg, vault)
	if err != nil {
		return err
	}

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
		explainer = llm.NewExplainer(llm.ExplainerConfig{LLM: cfg.LLM, Client: llmClient, Store: st, Vault: vault, Registry: reg, Language: cfg.Notifiers.Language})
	}

	var outMu sync.Mutex
	writeOut := func(line string) {
		outMu.Lock()
		defer outMu.Unlock()
		_, _ = fmt.Fprintln(g.stdout(), line)
	}
	receiver, err := traps.NewReceiver(traps.ReceiverConfig{
		Store:         st,
		Registry:      reg,
		Notifiers:     reg.Notifiers(),
		Explain:       (&intrusionExplainer{explainer: explainer, renderer: NewRenderer(g, false), out: writeOut, nowFn: g.Now, ending: ctx.Done()}).explain,
		OnNotSent:     func(err error) { writeOut(notSentLine(err)) },
		MinimalDetail: cfg.Notifiers.MinimalDetail,
		HMACSecret:    hmacSecret,
		Now:           g.Now,
	})
	if err != nil {
		return err
	}
	defer sendAlerts(receiver) // after the listeners below have ended
	listener, err := traps.NewProtocolListener(traps.ListenerConfig{
		Receiver:   receiver,
		MaxConns:   maxConns,
		DailyBytes: dailyBytes,
	})
	if err != nil {
		return err
	}

	decoys, err := bindDecoyListeners(nil, pgAddr, smtpAddr)
	if err != nil {
		return err
	}
	defer decoys.close()
	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go sendUnsent(ctx, receiver)

	errCh := make(chan error, 2)
	decoys.serve(ctx, &wg, listener, errCh)
	addrs := decoys.addrs()
	if opts.ReadyCh != nil {
		select {
		case opts.ReadyCh <- addrs:
		default:
		}
	}

	for _, line := range decoyListenLines(ctx, " KYUU trap listen", addrs, st, hmacSecret) {
		writeOut(line)
	}
	if cfg.EnforcementEnabled() {
		writeOut(trapListenNoEnforcementLine)
	}

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}

// sendUnsent sends the alerts that no channel took, also those from before KYUU started, once one does.
func sendUnsent(ctx context.Context, receiver *traps.Receiver) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		receiver.SendUnsent(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// sendAlerts ends receiver, and waits, for a while, until its alerts are on their way.
func sendAlerts(receiver *traps.Receiver) {
	sent := make(chan struct{})
	go func() { receiver.Close(); close(sent) }()
	select {
	case <-sent:
	case <-time.After(alertsAtEnd):
	}
}

// alertsAtEnd is how long the end of a decoy waits for its alerts.
const alertsAtEnd = 15 * time.Second

// trapListenNoEnforcementLine is printed by kyuu trap listen when enforcement is configured: only the
// process that owns enforcement may act on decoy logins.
const trapListenNoEnforcementLine = " Direct blocking · not applied to these logins · run the listeners in kyuu serve (--postgres, --smtp)"

// decoyListeners are the bound Postgres and SMTP decoy listeners (nil when off).
type decoyListeners struct {
	postgres, smtp net.Listener
}

// bindDecoyListeners binds the Postgres and SMTP decoy addresses ("" skips one) with listen (default
// net.Listen). On error nothing stays bound.
func bindDecoyListeners(listen func(network, address string) (net.Listener, error), pgAddr, smtpAddr string) (decoyListeners, error) {
	if listen == nil {
		listen = net.Listen
	}
	var d decoyListeners
	for _, l := range []struct {
		kind, addr, flag string
		ln               *net.Listener
	}{
		{traps.ValueKindPostgres, pgAddr, "--postgres", &d.postgres},
		{traps.ValueKindSMTP, smtpAddr, "--smtp", &d.smtp},
	} {
		if l.addr == "" {
			continue
		}
		ln, err := listen("tcp", l.addr)
		if err != nil {
			d.close()
			return decoyListeners{}, decoyListenError(l.kind, l.addr, l.flag, err)
		}
		*l.ln = ln
	}
	return d, nil
}

// decoyListenError wraps a decoy listener bind error. A permission error on a port below 1024 says how to
// allow it, since KYUU runs as a non-root user.
func decoyListenError(kind, addr, flag string, err error) error {
	if errors.Is(err, os.ErrPermission) {
		if _, p, splitErr := net.SplitHostPort(addr); splitErr == nil {
			if port, convErr := strconv.Atoi(p); convErr == nil && port > 0 && port < 1024 {
				return fmt.Errorf("app: %s decoy listener on %s: %w · ports below 1024 need CAP_NET_BIND_SERVICE (systemd AmbientCapabilities=CAP_NET_BIND_SERVICE), or choose another port with %s", kind, addr, err, flag)
			}
		}
	}
	return fmt.Errorf("app: %s decoy listener on %s: %w", kind, addr, err)
}

func (d decoyListeners) close() {
	for _, ln := range []net.Listener{d.postgres, d.smtp} {
		if ln != nil {
			_ = ln.Close()
		}
	}
}

func (d decoyListeners) addrs() TrapListenAddrs {
	var a TrapListenAddrs
	if d.postgres != nil {
		a.Postgres = d.postgres.Addr().String()
	}
	if d.smtp != nil {
		a.SMTP = d.smtp.Addr().String()
	}
	return a
}

// serve answers decoy logins on the bound listeners until ctx is done. A listener error is sent to errCh
// without blocking.
func (d decoyListeners) serve(ctx context.Context, wg *sync.WaitGroup, l *traps.ProtocolListener, errCh chan<- error) {
	if l == nil {
		return
	}
	run := func(ln net.Listener, serve func(context.Context, net.Listener) error) {
		if ln == nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := serve(ctx, ln); err != nil {
				select {
				case errCh <- err:
				default:
				}
			}
		}()
	}
	run(d.postgres, l.ServePostgres)
	run(d.smtp, l.ServeSMTP)
}

// decoyListenLines reports the bound decoy listeners, the decoy endpoints, and a missing HMAC secret.
func decoyListenLines(ctx context.Context, prefix string, addrs TrapListenAddrs, st *store.Store, hmacSecret []byte) []string {
	parts := []string{prefix}
	if addrs.Postgres != "" {
		parts = append(parts, "postgres "+addrs.Postgres)
	}
	if addrs.SMTP != "" {
		parts = append(parts, "smtp "+addrs.SMTP)
	}
	lines := []string{strings.Join(parts, " · "), decoyEndpointsLine(ctx, st)}
	if len(hmacSecret) == 0 {
		lines = append(lines, " No canary HMAC secret · per-source values do not match")
	}
	return lines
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
		DecoyDepth:      tc.DecoyDepth,
		ListenerHost:    strings.TrimSpace(tc.ProtocolListener.PublicHost),
		PostgresPort:    tc.ProtocolListener.PostgresPort,
		SMTPPort:        tc.ProtocolListener.SMTPPort,

		InferenceBaseURL: tc.InferenceDecoy.KeyBaseURL(),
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
			_, _ = fmt.Fprintf(out, "    %-9s %s · kyuu serve --%s\n", labels[kind], strings.ReplaceAll(endpoint, ".", "[.]"), kind)
		}
	}
	if t.Metadata["per_source_values"] == "true" {
		_, _ = fmt.Fprintln(out, "    Values    per source network")
	}
	if t.Metadata["decoy_depth"] == "true" {
		_, _ = fmt.Fprintln(out, "    Depth     backup link serves an archive with a second key")
	}
}
