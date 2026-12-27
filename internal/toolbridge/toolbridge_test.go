package toolbridge

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestOnlyTheRunMayCall(t *testing.T) {
	ran := 0
	b, err := Start(t.Context(), []Tool{{Name: "look", Run: func(context.Context, map[string]any) (any, error) { ran++; return "seen", nil }}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"look"}}`
	send := func(change func(*http.Request)) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, b.URL(), strings.NewReader(call))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+b.Token())
		change(req)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	for name, change := range map[string]func(*http.Request){
		"no token":     func(r *http.Request) { r.Header.Del("Authorization") },
		"wrong token":  func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("0", 64)) },
		"another name": func(r *http.Request) { r.Host = "attacker.example" },
		"a web page":   func(r *http.Request) { r.Header.Set("Origin", "http://"+r.Host) },
	} {
		if code, _ := send(change); code != http.StatusForbidden && code != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, code)
		}
	}
	if ran != 0 {
		t.Fatalf("the tool ran %d times for strangers", ran)
	}
	if code, body := send(func(*http.Request) {}); code != http.StatusOK || !strings.Contains(body, "seen") {
		t.Fatalf("the run itself: %d %s", code, body)
	}
	b.max = 1
	if _, body := send(func(*http.Request) {}); ran != 1 || !strings.Contains(body, "No calls are left") {
		t.Fatalf("after the last call: ran %d, %s", ran, body)
	}
}
