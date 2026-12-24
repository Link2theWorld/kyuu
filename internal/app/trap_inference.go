package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/decoyinference"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

// DefaultInferenceListen is the default `kyuu trap inference listen` address. Loopback until the operator
// exposes it.
const DefaultInferenceListen = "127.0.0.1:8088"

const (
	inferenceKeyFileVersion = 1
	maxInferenceKeyFile     = 32 << 20
	// maxHostsShown bounds the hosts printed by the summary. --json lists all of them.
	maxHostsShown = 200
)

// TrapInferenceListenOptions configures `kyuu trap inference listen`.
type TrapInferenceListenOptions struct {
	Addr     string // listen address (default traps.inference_decoy.listen_addr, then 127.0.0.1:8088)
	KeysPath string // key file written by `kyuu trap inference export-keys`
	ReadyCh  chan<- string
}

// inferenceKeyFile is the file moved to a host that runs the service without the trap store. It holds
// SHA-256 values and trap IDs, no keys, host names, or paths.
type inferenceKeyFile struct {
	Version   int                  `json:"version"`
	CreatedAt time.Time            `json:"created_at"`
	Keys      []traps.InferenceKey `json:"keys"`
}

// newInferenceService builds the decoy inference service for cfg. vault may be nil: with capture full it is
// opened or created here. imported is the number of keys from a key file. The returned lines describe the service for the start output.
func newInferenceService(ctx context.Context, g GlobalOptions, cfg *core.Config, vault *security.Vault, st *store.Store, receiver *traps.Receiver, imported int, writeOut func(string)) (*decoyinference.Service, []string, error) {
	decoy := cfg.Traps.InferenceDecoy
	if !decoy.Enabled {
		return nil, nil, errors.New("app: traps.inference_decoy.enabled is false")
	}
	if decoy.CaptureFull() && vault == nil {
		v, err := OpenVaultIfNeeded(g, cfg, true)
		if err != nil {
			return nil, nil, fmt.Errorf("app: traps.inference_decoy.capture full needs the vault: %w", err)
		}
		vault = v
	}
	svcCfg := decoyinference.Config{
		Authority: receiver,
		Store:     st,
		Now:       g.nowUTC,
		OnError: func(err error) {
			writeOut(" KYUU trap inference · error · " + core.SanitizeUntrustedText(err.Error(), 240))
		},
	}
	if vault != nil {
		svcCfg.Sealer = vault
	}
	answers := " Answers · built-in responder"
	if decoy.UsesLLM() {
		if g.NoLLM {
			decoy.Responder = core.InferenceResponderBuiltin
			answers += " · --no-llm"
		} else {
			if !cfg.LLM.Enabled() {
				return nil, nil, errors.New("app: traps.inference_decoy.responder llm needs llm.provider")
			}
			client, err := llm.NewClient(cfg.LLM, vault, g.HTTPClient)
			if err != nil {
				return nil, nil, err
			}
			svcCfg.LLM, svcCfg.LLMConfig = client, cfg.LLM
			answers = fmt.Sprintf(" Answers · %s · prompts are sent to this provider · %d tokens a day", client.Provider(), decoy.LLMDailyTokens)
		}
	}
	svcCfg.Decoy = decoy
	svc, err := decoyinference.New(ctx, svcCfg)
	if err != nil {
		return nil, nil, err
	}
	d := decoy.WithDefaults()
	lines := []string{
		fmt.Sprintf("%s · capture %s · retention %d d", strings.Join(d.Modes, ", "), strings.ToLower(d.Capture), d.RetentionDays),
		answers,
	}
	if d.HasMode(core.InferenceModeOpenAI) {
		keys, err := receiver.ExportInferenceKeys(ctx)
		switch {
		case err != nil:
			lines = append(lines, " Decoy keys · unknown")
		case len(keys) == 0 && imported == 0:
			lines = append(lines, " Decoy keys · none · OpenAI requests get 401 · kyuu trap plan issues keys")
		case imported > 0:
			lines = append(lines, fmt.Sprintf(" Decoy keys · %d in the trap store · %d from the key file", len(keys), imported))
		default:
			lines = append(lines, fmt.Sprintf(" Decoy keys · %d in the trap store", len(keys)))
		}
	}
	return svc, lines, nil
}

// serveInferenceDecoy runs svc on ln until ctx is done. A listener error is sent to errCh without blocking.
func serveInferenceDecoy(ctx context.Context, wg *sync.WaitGroup, svc *decoyinference.Service, ln net.Listener, errCh chan<- error) {
	if svc == nil || ln == nil {
		return
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := svc.Serve(ctx, ln); err != nil {
			select {
			case errCh <- err:
			default:
			}
		}
	}()
}

// inferenceEventHook passes the use of a per-source key on the decoy inference service to auto-defense. Use
// of an internal key reaches it as an INTRUSION. It returns nil when either is off, as before.
func inferenceEventHook(ctx context.Context, cfg *core.Config, autoDefSvc *AutoDefenseService) func(core.TrapTriggerEvent) {
	if autoDefSvc == nil || !cfg.Traps.InferenceDecoy.Enabled {
		return nil
	}
	return func(ev core.TrapTriggerEvent) {
		if isPerSourceInferenceUse(ev) {
			autoDefSvc.SubmitTrapEvent(ctx, ev, nil)
		}
	}
}

// isPerSourceInferenceUse reports whether ev is a prompt sent with a per-source decoy key. Requests without an
// issued key stay out of auto-defense: ordinary clients of an open inference address look like agent tools.
func isPerSourceInferenceUse(ev core.TrapTriggerEvent) bool {
	return ev.Kind == core.TrapEventExternalValueUsed && ev.Headers[core.InferenceEventHeader] == core.InferenceStageUsed
}

// RunTrapInferenceListen answers OpenAI and Ollama requests until ctx is done. Use of an issued decoy key
// goes through the trap pipeline; other requests are external recon. It runs no enforcement.
func RunTrapInferenceListen(ctx context.Context, g GlobalOptions, opts TrapInferenceListenOptions) error {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return err
	}
	if !cfg.Traps.InferenceDecoy.Enabled {
		return errors.New("app: kyuu trap inference listen needs traps.inference_decoy.enabled: true")
	}
	addr := trapListenAddr(opts.Addr, cfg.Traps.InferenceDecoy.ServeAddr(), DefaultInferenceListen)
	if addr == "" {
		return errors.New("app: kyuu trap inference listen needs a --listen address")
	}
	var imported []traps.InferenceKey
	if strings.TrimSpace(opts.KeysPath) != "" {
		if imported, err = readInferenceKeyFile(opts.KeysPath); err != nil {
			return err
		}
	}

	vault, err := OpenVaultIfNeeded(g, cfg, cfg.Traps.InferenceDecoy.CaptureFull())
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
	defer func() { _ = st.Close() }()
	reg, cleanupIntel, err := BuildRegistry(cfg, vault, g.HTTPClient, g.ExtraPlugins)
	if err != nil {
		return err
	}
	defer cleanupIntel()

	var explainer *llm.Explainer
	if cfg.LLM.Enabled() {
		client, err := llm.NewClient(cfg.LLM, vault, g.HTTPClient)
		if err != nil {
			return err
		}
		explainer = llm.NewExplainer(llm.ExplainerConfig{LLM: cfg.LLM, Client: client, Store: st, Vault: vault, Registry: reg})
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
		MinimalDetail:    cfg.Notifiers.MinimalDetail,
		HMACSecret:       hmacSecret,
		Now:              g.Now,
		InferenceBaseURL: cfg.Traps.InferenceDecoy.KeyBaseURL(),
	})
	if err != nil {
		return err
	}
	if len(imported) > 0 {
		if err := receiver.SetInferenceKeys(imported); err != nil {
			return err
		}
	}
	svc, lines, err := newInferenceService(ctx, g, cfg, vault, st, receiver, len(imported), writeOut)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return decoyListenError("inference", addr, "--listen", err)
	}
	bound := ln.Addr().String()
	if opts.ReadyCh != nil {
		select {
		case opts.ReadyCh <- bound:
		default:
		}
	}
	writeOut(" KYUU trap inference · listening on " + bound + " · " + lines[0])
	for _, line := range lines[1:] {
		writeOut(line)
	}
	if cfg.EnforcementEnabled() {
		writeOut(" Direct blocking · not applied to these requests · set traps.inference_decoy.listen_addr and run kyuu serve")
	}
	return svc.Serve(ctx, ln)
}

func readInferenceKeyFile(path string) ([]traps.InferenceKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("app: inference key file: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxInferenceKeyFile+1))
	if err != nil {
		return nil, fmt.Errorf("app: inference key file: %w", err)
	}
	if len(raw) > maxInferenceKeyFile {
		return nil, fmt.Errorf("app: inference key file is larger than %d bytes", maxInferenceKeyFile)
	}
	var file inferenceKeyFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("app: inference key file: %w", err)
	}
	if file.Version != inferenceKeyFileVersion {
		return nil, fmt.Errorf("app: inference key file version %d, want %d", file.Version, inferenceKeyFileVersion)
	}
	if err := traps.ValidateInferenceKeys(file.Keys); err != nil {
		return nil, err
	}
	return file.Keys, nil
}

// TrapInferenceKeysResult reports a written key file.
type TrapInferenceKeysResult struct {
	Path string `json:"path"`
	Keys int    `json:"keys"`
}

// RunTrapInferenceExportKeys writes the SHA-256 of every active LLM decoy key to outPath, for a host that
// runs the service without the trap store, the vault, or the canary HMAC secret.
func RunTrapInferenceExportKeys(ctx context.Context, g GlobalOptions, outPath string) (*TrapInferenceKeysResult, error) {
	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		return nil, errors.New("app: kyuu trap inference export-keys needs --output <file>")
	}
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	vault, err := OpenVaultIfNeeded(g, cfg, false)
	if err != nil {
		return nil, err
	}
	hmacSecret, err := canaryHMACSecret(cfg, vault)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = st.Close() }()
	receiver, err := traps.NewReceiver(traps.ReceiverConfig{Store: st, HMACSecret: hmacSecret, Now: g.Now})
	if err != nil {
		return nil, err
	}
	keys, err := receiver.ExportInferenceKeys(ctx)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("app: no active OpenAI or LLM gateway decoy keys · kyuu trap plan issues them")
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].SHA256 < keys[j].SHA256 })
	raw, err := json.MarshalIndent(inferenceKeyFile{Version: inferenceKeyFileVersion, CreatedAt: g.nowUTC().Truncate(time.Second), Keys: keys}, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := replaceFile(outPath, append(raw, '\n')); err != nil {
		return nil, fmt.Errorf("app: write inference key file: %w", err)
	}
	res := &TrapInferenceKeysResult{Path: outPath, Keys: len(keys)}
	if !g.JSON {
		_, _ = fmt.Fprintf(g.stdout(), " KYUU trap inference · %d decoy key hashes written to %s\n", res.Keys, res.Path)
	}
	return res, nil
}

// replaceFile writes data with mode 0600 and moves it into place.
func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(data)
	if err := errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// inferenceCaptures is the capture store opened for one CLI command.
type inferenceCaptures struct {
	cfg    *core.Config
	st     *store.Store
	store  *decoyinference.CaptureStore // nil when the service never ran with this database
	purged int64
}

// openInferenceCaptures opens the capture store and removes expired captures. It creates no tables.
func openInferenceCaptures(ctx context.Context, g GlobalOptions) (*inferenceCaptures, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(cfg.Storage.DBPath); errors.Is(err, os.ErrNotExist) {
		return &inferenceCaptures{cfg: cfg}, nil
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	c := &inferenceCaptures{cfg: cfg, st: st}
	if !decoyinference.CaptureTablesExist(ctx, st.DB()) {
		return c, nil
	}
	if c.store, err = decoyinference.OpenCaptureStore(ctx, st.DB(), nil); err == nil {
		c.purged, err = c.store.Purge(ctx, g.nowUTC(), cfg.Traps.InferenceDecoy.WithDefaults().RetentionDays)
	}
	if err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

func (c *inferenceCaptures) close() {
	if c.st != nil {
		_ = c.st.Close()
	}
}

// purgeInferenceCaptures removes expired captures from st. It does nothing when the service never ran with
// this database.
func purgeInferenceCaptures(ctx context.Context, cfg *core.Config, st *store.Store, now time.Time) error {
	if !decoyinference.CaptureTablesExist(ctx, st.DB()) {
		return nil
	}
	captures, err := decoyinference.OpenCaptureStore(ctx, st.DB(), nil)
	if err != nil {
		return err
	}
	_, err = captures.Purge(ctx, now, cfg.Traps.InferenceDecoy.WithDefaults().RetentionDays)
	return err
}

// RunTrapInferenceList returns the newest captures without bodies.
func RunTrapInferenceList(ctx context.Context, g GlobalOptions, limit int) ([]decoyinference.Capture, error) {
	c, err := openInferenceCaptures(ctx, g)
	if err != nil {
		return nil, err
	}
	defer c.close()
	list := []decoyinference.Capture{}
	if c.store != nil {
		got, err := c.store.List(ctx, limit)
		if err != nil {
			return nil, err
		}
		list = append(list, got...)
	}
	if g.JSON {
		return list, nil
	}
	if len(list) == 0 {
		_, _ = fmt.Fprintln(g.stdout(), " KYUU trap inference · no captures")
		return list, nil
	}
	_, _ = fmt.Fprintf(g.stdout(), " KYUU trap inference · %d captures\n", len(list))
	for _, it := range list {
		_, _ = fmt.Fprintln(g.stdout(), " "+captureLine(it))
	}
	return list, nil
}

func captureLine(c decoyinference.Capture) string {
	m := c.Meta
	parts := []string{c.ID, c.RecordedAt.Format("2006-01-02 15:04:05Z"), c.SourceIP, fmt.Sprintf("%s %s %s %d", m.Mode, m.Method, m.Endpoint, m.Status)}
	if c.KeySHA256 != "" {
		parts = append(parts, c.KeyKind+" key "+c.KeySHA256[:min(16, len(c.KeySHA256))])
	} else {
		parts = append(parts, "no decoy key")
	}
	if m.Model != "" {
		parts = append(parts, "model "+m.Model)
	}
	if m.Messages > 0 {
		parts = append(parts, fmt.Sprintf("%d messages", m.Messages))
	}
	if m.ToolCount > 0 {
		parts = append(parts, fmt.Sprintf("%d tools", m.ToolCount))
	}
	if m.HostCount > 0 {
		parts = append(parts, fmt.Sprintf("%d hosts", m.HostCount))
	}
	if c.BodyBytes > 0 {
		parts = append(parts, fmt.Sprintf("body %d bytes", c.BodyBytes))
	}
	return decoyinference.SafeText(strings.Join(parts, " · "), 0, false)
}

// TrapInferenceCapture is one capture with its request body, decrypted and sanitized for display.
type TrapInferenceCapture struct {
	Capture decoyinference.Capture `json:"capture"`
	Body    string                 `json:"body,omitempty"`
}

// RunTrapInferenceShow returns one capture. A stored body is decrypted with the vault; secrets in it were
// replaced by fingerprints before it was stored.
func RunTrapInferenceShow(ctx context.Context, g GlobalOptions, id string) (*TrapInferenceCapture, error) {
	c, err := openInferenceCaptures(ctx, g)
	if err != nil {
		return nil, err
	}
	defer c.close()
	if c.store == nil {
		return nil, decoyinference.ErrCaptureNotFound
	}
	it, body, err := c.store.Get(ctx, id)
	if errors.Is(err, decoyinference.ErrVaultNeeded) {
		vault, vErr := OpenVaultIfNeeded(g, c.cfg, true)
		if vErr != nil {
			return nil, vErr
		}
		sealed, oErr := decoyinference.OpenCaptureStore(ctx, c.st.DB(), vault)
		if oErr != nil {
			return nil, oErr
		}
		it, body, err = sealed.Get(ctx, id)
	}
	if err != nil {
		return nil, err
	}
	res := &TrapInferenceCapture{Capture: it, Body: displayBody(body)}
	if g.JSON {
		return res, nil
	}
	w := g.stdout()
	m := it.Meta
	_, _ = fmt.Fprintln(w, " "+captureLine(it))
	field := func(name, value string) {
		if value != "" {
			_, _ = fmt.Fprintf(w, "   %-15s %s\n", name, decoyinference.SafeText(value, 4000, false))
		}
	}
	field("expires", it.ExpiresAt.Format("2006-01-02 15:04:05Z"))
	field("trap", it.TrapID)
	field("key sha256", it.KeySHA256)
	field("roles", countList(m.Roles))
	field("characters", countList(m.RoleChars))
	field("tokens", fmt.Sprintf("%d prompt, %d answer (estimates)", m.PromptTokens, m.CompletionTokens))
	field("tools", strings.Join(m.Tools, ", "))
	field("hosts", strings.Join(m.Hosts, ", "))
	field("prompt sha256", m.PromptSHA256)
	field("answered by", m.Responder)
	names := make([]string, 0, len(m.Headers))
	for name := range m.Headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		field("header", name+": "+m.Headers[name])
	}
	switch {
	case res.Body != "":
		field("secrets", fmt.Sprintf("%d replaced by fingerprints", m.Redactions))
		_, _ = fmt.Fprintln(w, " Request body")
		_, _ = fmt.Fprintln(w, res.Body)
	case m.BodyNote != "":
		field("body", "not stored · "+m.BodyNote)
	default:
		field("body", "not stored")
	}
	return res, nil
}

// displayBody indents a JSON body and removes control and hidden characters.
func displayBody(body []byte) string {
	var out bytes.Buffer
	if json.Indent(&out, body, "", "  ") == nil {
		body = out.Bytes()
	}
	return decoyinference.SafeText(string(body), 0, true)
}

func countList(m map[string]int) string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	for i, name := range names {
		names[i] = fmt.Sprintf("%s %d", name, m[name])
	}
	return strings.Join(names, ", ")
}

// TrapInferenceDeleteResult reports removed captures.
type TrapInferenceDeleteResult struct {
	Deleted int64 `json:"deleted"`
}

// RunTrapInferenceDelete removes the capture id, or every capture with all.
func RunTrapInferenceDelete(ctx context.Context, g GlobalOptions, id string, all bool) (*TrapInferenceDeleteResult, error) {
	id = strings.TrimSpace(id)
	if (id == "") == !all {
		return nil, errors.New("app: kyuu trap inference delete needs one capture ID or --all")
	}
	c, err := openInferenceCaptures(ctx, g)
	if err != nil {
		return nil, err
	}
	defer c.close()
	res := &TrapInferenceDeleteResult{}
	switch {
	case all && c.store != nil:
		if res.Deleted, err = c.store.DeleteAll(ctx); err != nil {
			return nil, err
		}
	case !all && c.store == nil:
		return nil, decoyinference.ErrCaptureNotFound
	case !all:
		if err := c.store.Delete(ctx, id); err != nil {
			return nil, err
		}
		res.Deleted = 1
	}
	if !g.JSON {
		_, _ = fmt.Fprintf(g.stdout(), " KYUU trap inference · %d captures deleted\n", res.Deleted)
	}
	return res, nil
}

// RunTrapInferencePurge removes expired captures.
func RunTrapInferencePurge(ctx context.Context, g GlobalOptions) (*TrapInferenceDeleteResult, error) {
	c, err := openInferenceCaptures(ctx, g)
	if err != nil {
		return nil, err
	}
	defer c.close()
	if !g.JSON {
		_, _ = fmt.Fprintf(g.stdout(), " KYUU trap inference · %d expired captures deleted · retention %d d\n", c.purged, c.cfg.Traps.InferenceDecoy.WithDefaults().RetentionDays)
	}
	return &TrapInferenceDeleteResult{Deleted: c.purged}, nil
}

// RunTrapInferenceSummary aggregates the stored metadata and lists the hosts mentioned in captured requests.
func RunTrapInferenceSummary(ctx context.Context, g GlobalOptions) (*decoyinference.Summary, error) {
	c, err := openInferenceCaptures(ctx, g)
	if err != nil {
		return nil, err
	}
	defer c.close()
	sum := decoyinference.Summary{HostsComplete: true, Hosts: []decoyinference.HostMention{}}
	if c.store != nil {
		if sum, err = c.store.Summarize(ctx, g.nowUTC()); err != nil {
			return nil, err
		}
	}
	if g.JSON {
		return &sum, nil
	}
	w := g.stdout()
	if sum.Captures == 0 {
		_, _ = fmt.Fprintln(w, " KYUU trap inference · no captures")
		return &sum, nil
	}
	const day = "2006-01-02 15:04Z"
	_, _ = fmt.Fprintf(w, " KYUU trap inference · %d captures · %d with body · %d sources · %d decoy keys · %s to %s\n",
		sum.Captures, sum.WithBody, sum.Sources, sum.Keys, sum.FirstSeen.Format(day), sum.LastSeen.Format(day))
	if s := countList(sum.Models); s != "" {
		_, _ = fmt.Fprintln(w, " Models · "+decoyinference.SafeText(s, 2000, false))
	}
	if s := countList(sum.Tools); s != "" {
		_, _ = fmt.Fprintln(w, " Tools · "+decoyinference.SafeText(s, 2000, false))
	}
	if sum.Today.Dropped > 0 {
		_, _ = fmt.Fprintf(w, " Not stored today · %d requests over the daily limit\n", sum.Today.Dropped)
	}
	if len(sum.Hosts) == 0 {
		_, _ = fmt.Fprintln(w, " Hosts mentioned · none")
		return &sum, nil
	}
	_, _ = fmt.Fprintf(w, " Hosts mentioned · %d\n", len(sum.Hosts))
	for _, h := range sum.Hosts[:min(len(sum.Hosts), maxHostsShown)] {
		_, _ = fmt.Fprintf(w, "   %s · %d captures · %d with a decoy key · %d sources · last %s\n", decoyinference.SafeText(h.Host, 256, false), h.Captures, h.WithKey, h.Sources, h.LastSeen.Format(day))
	}
	if len(sum.Hosts) > maxHostsShown {
		_, _ = fmt.Fprintf(w, "   %d more with --json\n", len(sum.Hosts)-maxHostsShown)
	}
	if !sum.HostsComplete {
		_, _ = fmt.Fprintln(w, " Host list incomplete · a request named more hosts than are stored")
	}
	return &sum, nil
}
