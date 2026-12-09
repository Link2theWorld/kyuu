package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func runCLI(t *testing.T, argv ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := Execute(context.Background(), argv, strings.NewReader(""), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestCLI_ADHelp(t *testing.T) {
	for _, argv := range [][]string{{"ad"}, {"help", "ad"}, {"ad", "help"}, {"ad", "check", "--help"}} {
		code, out, errOut := runCLI(t, argv...)
		if code != 0 {
			t.Fatalf("kyuu %v exited %d: %s", argv, code, errOut)
		}
		for _, tok := range []string{"kyuu ad check", "--domain"} {
			if !strings.Contains(out, tok) {
				t.Errorf("kyuu %v help misses %q:\n%s", argv, tok, out)
			}
		}
		assertCleanCopy(t, "ad help", out)
	}
	if _, out, _ := runCLI(t, "help"); !strings.Contains(out, "ad check") {
		t.Errorf("root help does not list ad check:\n%s", out)
	}
}

func TestCLI_ADUsageErrors(t *testing.T) {
	if code, _, errOut := runCLI(t, "--no-color", "ad", "bogus"); code != 2 || !strings.Contains(errOut, "unknown ad subcommand") {
		t.Errorf("ad bogus: code=%d err=%q", code, errOut)
	}
	if code, _, errOut := runCLI(t, "--no-color", "ad", "check", "extra"); code != 2 || !strings.Contains(errOut, "unexpected argument") {
		t.Errorf("ad check extra: code=%d err=%q", code, errOut)
	}

	cfgPath := filepath.Join(t.TempDir(), "kyuu.yaml")
	cfg := core.DefaultConfig()
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI(t, "--no-color", "ad", "check", "--config", cfgPath)
	if code != 1 || !strings.Contains(errOut, "no ad.domains configured") {
		t.Errorf("ad check without domains: code=%d err=%q", code, errOut)
	}
}
