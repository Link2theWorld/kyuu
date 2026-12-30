package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

// TarpitFakeConsoleOptions carries the fake console flags of `kyuu tarpit`. A flag overrides its environment
// variable, which overrides tarpit.fake_console in the configuration file.
type TarpitFakeConsoleOptions struct {
	Enabled              *bool  // --fake-console, KYUU_TARPIT_FAKE_CONSOLE
	Accept               string // --fake-console-accept, KYUU_TARPIT_FAKE_CONSOLE_ACCEPT (comma-separated)
	DecoyCredentialsFile string // --decoy-credentials-file, KYUU_TARPIT_DECOY_CREDENTIALS_FILE
}

// resolveTarpitFakeConsole merges and validates the fake console settings and loads the decoy credential digests.
func resolveTarpitFakeConsole(g GlobalOptions, opts TarpitFakeConsoleOptions) (core.TarpitFakeConsoleConfig, []string, error) {
	path := g.configFile()
	cfg, err := core.LoadTarpitFakeConsole(path)
	if err != nil && (!errors.Is(err, os.ErrNotExist) || path != DefaultConfigPath) {
		return cfg, nil, err
	}
	if f := cfg.DecoyCredentialsFile; f != "" && !filepath.IsAbs(f) {
		cfg.DecoyCredentialsFile = filepath.Join(filepath.Dir(path), f)
	}

	if opts.Enabled != nil {
		cfg.Enabled = *opts.Enabled
	} else if v := strings.TrimSpace(os.Getenv("KYUU_TARPIT_FAKE_CONSOLE")); v != "" {
		if cfg.Enabled, err = strconv.ParseBool(v); err != nil {
			return cfg, nil, fmt.Errorf("app: KYUU_TARPIT_FAKE_CONSOLE must be 1 or 0, got %q", v)
		}
	}
	if v := firstNonEmpty(opts.Accept, os.Getenv("KYUU_TARPIT_FAKE_CONSOLE_ACCEPT")); v != "" {
		cfg.Accept = nil
		for _, a := range strings.Split(v, ",") {
			if a = strings.TrimSpace(a); a != "" {
				cfg.Accept = append(cfg.Accept, a)
			}
		}
	}
	if v := firstNonEmpty(opts.DecoyCredentialsFile, os.Getenv("KYUU_TARPIT_DECOY_CREDENTIALS_FILE")); v != "" {
		cfg.DecoyCredentialsFile = v
	}
	if err := cfg.Validate(); err != nil {
		return cfg, nil, err
	}
	if !cfg.Enabled || !cfg.Accepts(core.TarpitAcceptDecoyCredentials) {
		return cfg, nil, nil
	}
	hashes, err := tarpit.LoadDecoyCredentialHashes(cfg.DecoyCredentialsFile)
	return cfg, hashes, err
}

// resolveTarpitSeed loads the deployment seed kept next to the telemetry database, or creates it on first start.
// Without a database file there is nowhere to keep it and the seed lasts as long as the process.
func resolveTarpitSeed(dbPath string, needPersistent bool) (seed, note string, err error) {
	path, ok := tarpit.SeedPathForDB(dbPath)
	if !ok {
		if needPersistent {
			return "", "", errors.New("app: tarpit.fake_console needs --db <path>: tracing reads the seed and the telemetry stored there")
		}
		return tarpit.RandomSeed(), "seed random for this process (no --db file); tokens issued before a restart are not recognized", nil
	}
	seed, created, err := tarpit.LoadOrCreateSeed(path)
	if err != nil {
		return "", "", err
	}
	if created {
		return seed, "seed " + path + " (created)", nil
	}
	return seed, "seed " + path, nil
}

func printTarpitDeployment(w io.Writer, engine *tarpit.Engine, seedNote string, fc core.TarpitFakeConsoleConfig) {
	_, _ = fmt.Fprintf(w, " KYUU tarpit · %s\n", seedNote)
	_, _ = fmt.Fprintf(w, " KYUU tarpit · routes %s\n", strings.Join(engine.AdvertisedRoutes(), " "))
	if fc.Enabled {
		_, _ = fmt.Fprintf(w, " KYUU tarpit · fake console on · accepts %s\n", strings.Join(fc.Accept, ", "))
	}
}

// RunTarpitLearn reads how a website answers and writes that for `kyuu tarpit --like`. An empty out prints it.
func RunTarpitLearn(ctx context.Context, g GlobalOptions, site, out string) error {
	look, err := tarpit.LearnLook(ctx, g.HTTPClient, site)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(look, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if out == "" {
		_, err = g.stdout().Write(raw)
		return err
	}
	// The tarpit container runs as another user, and the file holds only what the site sends to everybody.
	if err := os.WriteFile(out, raw, 0o644); err != nil {
		return fmt.Errorf("app: write the look of the site: %w", err)
	}
	_, err = fmt.Fprintf(g.stdout(), " KYUU tarpit · %s · %s\n", look.Summary(), out)
	return err
}

// TarpitEntries is the result of `kyuu tarpit entries`.
type TarpitEntries struct {
	Entries []tarpit.Entry `json:"entries"`
	Forward []string       `json:"forward"`
}

// RunTarpitEntries prints what leads into the tarpit with the seed in seedFile, or next to dbPath.
func RunTarpitEntries(g GlobalOptions, dbPath, seedFile string) error {
	if seedFile == "" {
		var ok bool
		if seedFile, ok = tarpit.SeedPathForDB(firstNonEmpty(dbPath, os.Getenv("KYUU_TARPIT_DB_PATH"))); !ok {
			return errors.New("app: --db or --seed-file is required")
		}
	}
	seed, err := tarpit.ReadSeed(seedFile)
	if err != nil {
		return err
	}
	var res TarpitEntries
	res.Entries, res.Forward = tarpit.Entries(seed)
	if g.JSON {
		return writeIndentedJSON(g.stdout(), res)
	}
	title := map[string]string{"script": "In a script of the site, never used there", "api_description": "In \"paths\" of its API description"}
	var b strings.Builder
	for _, e := range res.Entries {
		fmt.Fprintf(&b, " %s\n   %s\n", title[e.Place], e.Text)
	}
	fmt.Fprintf(&b, " Forward to the tarpit\n   %s\n", strings.Join(res.Forward, "\n   "))
	_, err = io.WriteString(g.stdout(), b.String())
	return err
}

// TarpitTraceOptions configures `kyuu tarpit trace`.
type TarpitTraceOptions struct {
	Text     string
	File     string // "-" reads standard input
	DBPath   string
	SeedFile string
}

// TarpitTraceSession is one console session named by the traced text. Telemetry is nil when no row was read.
type TarpitTraceSession struct {
	Session        string                         `json:"session"`
	Matches        []tarpit.TrackingMatch         `json:"matches"`
	Telemetry      *tarpit.ConsoleSessionActivity `json:"telemetry"`
	TelemetryState string                         `json:"telemetry_state"`
}

// TarpitTraceResult is the result of `kyuu tarpit trace`.
type TarpitTraceResult struct {
	SeedFile string               `json:"seed_file"`
	Matched  bool                 `json:"matched"`
	Sessions []TarpitTraceSession `json:"sessions"`
}

// RunTarpitTrace reports whether a text holds tracking values of this deployment's console and which session
// received them. It reads the seed file and, when present, the telemetry database, and opens no connection.
func RunTarpitTrace(ctx context.Context, g GlobalOptions, opts TarpitTraceOptions) (TarpitTraceResult, error) {
	res := TarpitTraceResult{Sessions: []TarpitTraceSession{}}
	dbPath := firstNonEmpty(opts.DBPath, os.Getenv("KYUU_TARPIT_DB_PATH"))
	res.SeedFile = strings.TrimSpace(opts.SeedFile)
	if res.SeedFile == "" {
		path, ok := tarpit.SeedPathForDB(dbPath)
		if !ok {
			return res, errors.New("app: --db or --seed-file is required")
		}
		res.SeedFile = path
	}
	seed, err := tarpit.ReadSeed(res.SeedFile)
	if err != nil {
		return res, err
	}
	text, err := readTraceInput(g, opts)
	if err != nil {
		return res, err
	}

	index := make(map[string]int)
	for _, m := range tarpit.FindTrackingValues(seed, text) {
		i, ok := index[m.Session]
		if !ok {
			i = len(res.Sessions)
			index[m.Session] = i
			res.Sessions = append(res.Sessions, TarpitTraceSession{Session: m.Session})
		}
		res.Sessions[i].Matches = append(res.Sessions[i].Matches, m)
	}
	res.Matched = len(res.Sessions) > 0

	for i := range res.Sessions {
		s := &res.Sessions[i]
		s.TelemetryState = "Not assessed: no telemetry database given"
		if dbPath == "" {
			continue
		}
		if _, err := os.Stat(dbPath); err != nil {
			s.TelemetryState = "Not assessed: telemetry database cannot be read"
			continue
		}
		act, err := tarpit.ReadConsoleSession(ctx, dbPath, s.Session)
		if err != nil {
			return res, err
		}
		if act.Requests == 0 {
			s.TelemetryState = "Not assessed: no stored request of this session"
			continue
		}
		s.Telemetry, s.TelemetryState = &act, "read"
	}
	return res, nil
}

// readTraceInput returns the text to search. A file's name is searched too: exports carry a tracking value in it.
func readTraceInput(g GlobalOptions, opts TarpitTraceOptions) ([]byte, error) {
	switch {
	case (opts.File == "") == (opts.Text == ""):
		return nil, errors.New("app: give one text argument or --file <path>")
	case opts.File == "":
		return []byte(opts.Text), nil
	}
	in := g.stdin()
	name := ""
	if opts.File != "-" {
		fh, err := os.Open(opts.File)
		if err != nil {
			return nil, err
		}
		defer func() { _ = fh.Close() }()
		in, name = fh, filepath.Base(opts.File)
	}
	raw, err := io.ReadAll(io.LimitReader(in, tarpit.MaxTraceInput+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > tarpit.MaxTraceInput {
		return nil, fmt.Errorf("app: input is larger than %d MiB", tarpit.MaxTraceInput>>20)
	}
	return append([]byte(name+"\n"), raw...), nil
}

// maxTraceLines bounds the values and reads printed for one session; --json lists all.
const maxTraceLines = 10

// PrintTarpitTrace writes the text form of a trace result.
func PrintTarpitTrace(w io.Writer, res TarpitTraceResult) {
	if !res.Matched {
		_, _ = fmt.Fprintf(w, "No tracking value of the deployment with seed %s\n", res.SeedFile)
		return
	}
	line := func(label, value string) {
		_, _ = fmt.Fprintf(w, "  %-15s %s\n", label, core.SanitizeUntrustedText(value, 400))
	}
	at := func(t time.Time) string {
		if t.IsZero() {
			return "Unknown"
		}
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	block := func(label string, items []string) {
		for i, item := range items {
			if i == maxTraceLines {
				line("", fmt.Sprintf("%d more", len(items)-i))
				return
			}
			line(label, item)
			label = ""
		}
	}
	for _, s := range res.Sessions {
		_, _ = fmt.Fprintf(w, "Session %s\n", s.Session)
		if t := s.Telemetry; t != nil {
			line("Signed in", at(t.SignedIn))
			line("Last request", at(t.LastSeen))
			block("Source", t.SourceIPs)
			line("User", firstNonEmpty(t.User, "Unknown"))
			line("Requests", strconv.Itoa(t.Requests))
			block("Read", t.Reads)
		} else {
			line("Telemetry", s.TelemetryState)
		}
		values := make([]string, 0, len(s.Matches))
		for _, m := range s.Matches {
			values = append(values, fmt.Sprintf("%s (%s %d)", m.Value, m.Record, m.Number))
		}
		block("Matched", values)
	}
}

// RunTarpitDecoyHashes writes the SHA-256 digests of the credentials in active decoys, one per line, for
// tarpit.fake_console.decoy_credentials_file. The digests come from trap metadata; no credential is read.
// An empty outPath writes to standard output.
func RunTarpitDecoyHashes(ctx context.Context, g GlobalOptions, outPath string) (int, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return 0, err
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return 0, err
	}
	defer func() { _ = st.Close() }()
	issued, err := st.ListTraps(ctx, "", true)
	if err != nil {
		return 0, err
	}
	seen := make(map[string]bool)
	for _, tr := range issued {
		for _, entry := range append(strings.Split(tr.Metadata["credential_sha256s"], ","), tr.Metadata["credential_sha256"]) {
			sum := strings.ToLower(strings.TrimSpace(entry[strings.LastIndexByte(entry, ':')+1:]))
			if len(sum) == 64 {
				seen[sum] = true
			}
		}
	}
	if len(seen) == 0 {
		return 0, errors.New("app: no active decoy holds a credential digest")
	}
	sums := make([]string, 0, len(seen))
	for sum := range seen {
		sums = append(sums, sum)
	}
	sort.Strings(sums)
	body := strings.Join(sums, "\n") + "\n"
	if outPath == "" {
		_, err = io.WriteString(g.stdout(), body)
		return len(sums), err
	}
	return len(sums), os.WriteFile(outPath, []byte(body), 0o600)
}
