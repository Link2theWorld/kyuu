package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

func TestCLI_TarpitHelpAndUsage(t *testing.T) {
	for _, argv := range [][]string{{"help", "tarpit"}, {"tarpit", "--help"}, {"tarpit", "trace", "--help"}, {"tarpit", "decoy-hashes", "--help"}} {
		code, out, errOut := runCLI(t, argv...)
		if code != 0 {
			t.Fatalf("kyuu %v exited %d: %s", argv, code, errOut)
		}
		for _, tok := range []string{"--fake-console-accept", "Cost: an intruder may claim a break-in", "kyuu tarpit trace", "kyuu tarpit decoy-hashes"} {
			if !strings.Contains(out, tok) {
				t.Errorf("kyuu %v help misses %q", argv, tok)
			}
		}
		assertCleanCopy(t, "tarpit help", out)
	}
	for _, argv := range [][]string{{"tarpit", "bogus"}, {"tarpit", "trace"}, {"tarpit", "trace", "a", "b"}, {"tarpit", "trace", "a", "--file", "b"},
		{"tarpit", "decoy-hashes", "x"}, {"tarpit", "--fake-console=maybe"}} {
		if code, _, errOut := runCLI(t, argv...); code != 2 || errOut == "" {
			t.Errorf("kyuu %v: code=%d err=%q", argv, code, errOut)
		}
	}
}

func TestCLI_TarpitTraceWithoutMatch(t *testing.T) {
	db := filepath.Join(t.TempDir(), "tarpit.db")
	if code, _, errOut := runCLI(t, "tarpit", "trace", "text", "--db", db); code != 1 || !strings.Contains(errOut, "seed") {
		t.Errorf("missing seed file: code=%d err=%q", code, errOut)
	}
	if _, _, err := tarpit.LoadOrCreateSeed(db + ".seed"); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "tarpit", "trace", "ordinary text", "--db", db, "--json")
	var res struct {
		Matched  bool  `json:"matched"`
		Sessions []any `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(out), &res); code != 0 || err != nil || res.Matched || res.Sessions == nil {
		t.Errorf("code=%d out=%s err=%s", code, out, errOut)
	}
}
