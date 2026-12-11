package main

import (
	"bytes"
	"context"
	"flag"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/app"
)

func TestGlobalBooleanFlagParsingParity(t *testing.T) {
	for _, name := range []string{"no-color", "no-llm"} {
		for _, tc := range []struct {
			suffix string
			want   bool
			valid  bool
		}{
			{"", true, true},
			{"=TRUE", true, true},
			{"=False", false, true},
			{"=0", false, true},
			{"=flase", false, false},
			{"=", false, false},
		} {
			arg := "--" + name + tc.suffix
			t.Run(arg, func(t *testing.T) {
				var before, after app.GlobalOptions
				_, _, _, leadingErr := consumeLeadingGlobals([]string{arg, "demo"}, &before)
				fs := flag.NewFlagSet("demo", flag.ContinueOnError)
				bindGlobalFlags(fs, &after)
				_, _, trailingErr := parseInterspersedFlags(fs, []string{arg})
				if !tc.valid {
					if leadingErr == nil || trailingErr == nil {
						t.Fatalf("expected errors in both positions; got leading %v, trailing %v", leadingErr, trailingErr)
					}
					return
				}
				if leadingErr != nil || trailingErr != nil {
					t.Fatalf("unexpected errors: leading %v, trailing %v", leadingErr, trailingErr)
				}
				gotBefore, gotAfter := before.NoColor, after.NoColor
				if name == "no-llm" {
					gotBefore, gotAfter = before.NoLLM, after.NoLLM
				}
				if gotBefore != tc.want || gotAfter != tc.want {
					t.Fatalf("got leading %t and trailing %t; want %t in both positions", gotBefore, gotAfter, tc.want)
				}
			})
		}
	}
}

func TestExecuteRejectsInvalidLeadingGlobalBoolean(t *testing.T) {
	var stdout, stderr bytes.Buffer
	got := Execute(context.Background(), []string{"--no-color=flase", "demo", "--no-llm", "--work-dir", t.TempDir()}, nil, &stdout, &stderr)
	if got != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "invalid boolean value") {
		t.Fatalf("exit code = %d, stdout bytes = %d, stderr = %q; want usage error before running demo", got, stdout.Len(), stderr.String())
	}
}
