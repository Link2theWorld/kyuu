package app

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestDemoIntrusionInProcess(t *testing.T) {
	g := GlobalOptions{NoLLM: true, Stdout: io.Discard, Stderr: io.Discard}
	res, err := RunDemo(context.Background(), g, DemoOptions{SimulateIntrusion: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.SelfTest == nil || !res.SelfTest.EventRecorded || res.SelfTest.StatusCode != 200 {
		t.Fatalf("missing self-test acknowledgement: %+v", res.SelfTest)
	}
	if res.ReconDigest == nil || res.ReconDigest.TotalHits != 3 {
		t.Fatalf("want just the three external hits: %+v", res.ReconDigest)
	}
	if res.IntrusionAlert == nil {
		t.Fatal("missing simulated intrusion")
	}
	for _, trap := range res.Bundle.Traps {
		if !strings.HasPrefix(trap.CallbackURL, "https://demo.invalid/") {
			t.Errorf("unexpected demo callback URL: %q", trap.CallbackURL)
		}
	}
}
