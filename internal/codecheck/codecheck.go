// Package codecheck looks through a folder with source code the way a CI job does: Trivy for known problems in the
// versions of dependencies, Gitleaks for keys that were left in the code, Semgrep CE for risky code. Each tool runs in a
// container of its own, which can read the folder and has no network. What the tools need from the internet comes in a
// separate step, Prepare, which knows no folder. So no code can leave the computer.
package codecheck

import (
	"cmp"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Link2theWorld/kyuu/internal/codecopy"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// The names of the tools, for Run.
const (
	Gitleaks = "gitleaks"
	Semgrep  = "semgrep"
	Trivy    = "trivy"
)

const (
	maxFindings = 200
	toolTime    = 10 * time.Minute
	oldList     = 7 * 24 * time.Hour // Trivy's list of known problems grows every day
)

// ErrNoDocker says that the containers cannot run here.
var ErrNoDocker = errors.New("docker is not available")

//go:embed rules.yml
var rules []byte

type tool struct {
	name, version, image string
	megabytes            int // of the download
	args                 []string
	parse                func([]byte) ([]Finding, error)
}

// The images are named by digest, so nobody can put another one in their place. A new version has to be seven days old.
var tools = []tool{
	{
		// 8.30.1 of 2026-03-21, the newest one.
		name: Gitleaks, version: "8.30.1", megabytes: 25,
		image: "ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
		args: []string{"dir", source, "--redact", "--report-format", "json", "--report-path", "-", "--exit-code", "0",
			"--no-banner", "--no-color", "--log-level", "error"},
		parse: parseGitleaks,
	},
	{
		// 1.190.0 of 2026-12-17. The image also holds the paid engine, which --oss-only leaves alone.
		name: Semgrep, version: "1.190.0", megabytes: 460,
		image: "semgrep/semgrep@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402",
		args: []string{"scan", "--config", rulesDir + "/rules.yml", "--json", "--quiet", "--metrics", "off",
			"--disable-version-check", "--oss-only", "--no-rewrite-rule-ids", "--jobs", "2", source},
		parse: parseSemgrep,
	},
	{
		// 0.69.3 of 2026-03-03. Somebody else published 0.69.4, 0.69.5 and 0.69.6 in March 2026, with a program that steals
		// keys. The project names 0.69.2 and 0.69.3 as safe: GHSA-69fq-xp46-6x23. The three later advisories for 0.69.3 are
		// about plugins, Helm charts and lists from elsewhere, and none of them is used here.
		name: Trivy, version: "0.69.3", megabytes: 55,
		image: "ghcr.io/aquasecurity/trivy@sha256:bcc376de8d77cfe086a917230e818dc9f8528e3c852f7b1aff648949b6258d1c",
		args: []string{"fs", "--scanners", "vuln", "--format", "json", "--quiet", "--cache-dir", cache, "--skip-db-update",
			"--skip-java-db-update", "--offline-scan", "--skip-version-check", "--disable-telemetry", source},
		parse: parseTrivy,
	},
}

// index is the place of a tool in tools, or -1.
func index(name string) int {
	return slices.IndexFunc(tools, func(t tool) bool { return t.name == name })
}

// Finding is one problem in the code. It says where a key is and of which kind, never the key.
type Finding struct {
	Tool, Rule, Title, File   string
	Line                      int
	Severity                  string // as core.RiskLevel: CRITICAL, HIGH, MEDIUM, LOW
	Package, Installed, Fixed string // of a dependency
}

// Failure is a tool that gave no answer. Its part of the code is unchecked, not clean.
type Failure struct{ Tool, Reason string }

// Report is what the tools found, the most serious first.
type Report struct {
	Findings   []Finding
	More       int // findings beyond those
	Ran        []string
	Failed     []Failure
	KnownUntil time.Time // the date of the list that Trivy compared with
}

// Runner starts the tools. Its directory holds Trivy's list of known problems, about 2 GB.
type Runner struct {
	cacheDir string
	timeout  time.Duration // for one tool
}

// New returns a Runner that keeps what it downloads in cacheDir.
func New(cacheDir string) *Runner {
	if dir, err := filepath.Abs(cacheDir); err == nil {
		cacheDir = dir
	}
	return &Runner{cacheDir: cacheDir, timeout: toolTime}
}

func (r *Runner) trivyDir() string { return filepath.Join(r.cacheDir, "trivy") }

// Prepare downloads the images and Trivy's list of known problems, or brings the list up to date. progress hears what
// comes next.
func (r *Runner) Prepare(ctx context.Context, progress func(string)) error {
	if progress == nil {
		progress = func(string) {}
	}
	cpus, err := engine(ctx)
	if err != nil {
		return err
	}
	for _, t := range tools {
		if has(ctx, t) {
			continue
		}
		progress(fmt.Sprintf("%s %s, %d MB", t.name, t.version, t.megabytes))
		if _, err := docker(ctx, "pull", "--quiet", t.image); err != nil {
			return fmt.Errorf("download %s: %w", t.name, err)
		}
	}
	if err := os.MkdirAll(r.trivyDir(), 0o700); err != nil {
		return err
	}
	progress("list of known problems, 157 MB")
	name := containerName(Trivy)
	if _, err := container(ctx, name, fetchArgs(name, r.trivyDir(), cpus)); err != nil {
		return fmt.Errorf("download the list of known problems: %w", err)
	}
	if r.listDate().IsZero() {
		return errors.New("the list of known problems did not arrive")
	}
	return nil
}

// Available returns ErrNoDocker, with the reason, when the containers cannot run here.
func Available(ctx context.Context) error {
	_, err := engine(ctx)
	return err
}

// Ready reports whether Run has all it needs, with a list of known problems that is not too old.
func (r *Runner) Ready(ctx context.Context) bool {
	if time.Since(r.listDate()) > oldList {
		return false
	}
	if _, err := engine(ctx); err != nil {
		return false
	}
	return !slices.ContainsFunc(tools, func(t tool) bool { return !has(ctx, t) })
}

// listDate is zero when there is no list.
func (r *Runner) listDate() time.Time {
	var meta struct{ UpdatedAt time.Time }
	raw, err := os.ReadFile(filepath.Join(r.trivyDir(), "db", "metadata.json"))
	if err != nil || json.Unmarshal(raw, &meta) != nil {
		return time.Time{}
	}
	return meta.UpdatedAt
}

// Run looks through folder with the tools that are named, or with all of them, one after the other.
func (r *Runner) Run(ctx context.Context, folder string, names ...string) (Report, error) {
	var rep Report
	for _, name := range names {
		if index(name) < 0 {
			return rep, fmt.Errorf("codecheck: no tool %q", name)
		}
	}
	root, err := codecopy.Check(folder)
	if err != nil {
		return rep, err
	}
	cpus, err := engine(ctx)
	if err != nil {
		return rep, err
	}
	for _, t := range tools {
		if len(names) > 0 && !slices.Contains(names, t.name) {
			continue
		}
		found, err := r.scan(ctx, t, root, cpus)
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
		if err != nil {
			rep.Failed = append(rep.Failed, Failure{t.name, r.reason(err)})
			continue
		}
		rep.Ran = append(rep.Ran, t.name)
		rep.Findings = append(rep.Findings, found...)
		if t.name == Trivy {
			rep.KnownUntil = r.listDate()
		}
	}
	rep.sort()
	return rep, nil
}

func (r *Runner) scan(ctx context.Context, t tool, root string, cpus int) ([]Finding, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	if !has(ctx, t) {
		return nil, cmp.Or(ctx.Err(), errNotPrepared)
	}
	extra := ""
	switch t.name {
	case Trivy:
		if r.listDate().IsZero() {
			return nil, errNotPrepared
		}
		extra = bind(r.trivyDir(), cache, false)
	case Semgrep:
		if err := os.MkdirAll(r.cacheDir, 0o700); err != nil {
			return nil, err
		}
		dir, err := os.MkdirTemp(r.cacheDir, "rules-*")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		if err := os.WriteFile(filepath.Join(dir, "rules.yml"), rules, 0o600); err != nil {
			return nil, err
		}
		extra = bind(dir, rulesDir, false)
	}
	name := containerName(t.name)
	out, err := container(ctx, name, scanArgs(t, name, root, extra, cpus))
	if err != nil {
		return nil, err
	}
	return t.parse(out)
}

// sort puts the most serious findings first and cuts the list. Between equals, dependencies come last: there can be
// hundreds of them.
func (rep *Report) sort() {
	slices.SortStableFunc(rep.Findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(core.RiskLevel(b.Severity).Weight(), core.RiskLevel(a.Severity).Weight()),
			cmp.Compare(index(a.Tool), index(b.Tool)),
			cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Rule, b.Rule),
		)
	})
	rep.Findings = slices.Compact(rep.Findings)
	if n := len(rep.Findings); n > maxFindings {
		rep.Findings, rep.More = slices.Clip(rep.Findings[:maxFindings]), n-maxFindings
	}
}

func containerName(tool string) string {
	raw := make([]byte, 6)
	_, _ = rand.Read(raw) // never fails
	return "kyuu-codecheck-" + tool + "-" + hex.EncodeToString(raw)
}
