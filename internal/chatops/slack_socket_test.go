package chatops

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type oneSecret string

func (s oneSecret) Get(string) (string, error) { return string(s), nil }

// kyuu serve ended when the connection to Slack was cut, or stayed up without approvals.
func TestSlackConnectsAgainAfterALostConnection(t *testing.T) {
	first := slackRetryFirst
	slackRetryFirst = time.Millisecond
	t.Cleanup(func() { slackRetryFirst = first })

	var opened atomic.Int32
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/apps.connections.open", func(w http.ResponseWriter, _ *http.Request) {
		switch opened.Add(1) {
		case 1:
			w.WriteHeader(http.StatusBadGateway)
		case 2:
			_, _ = w.Write([]byte(`{"ok":false,"error":"internal_error"}`))
		case 3, 4, 5:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "url": "ws" + strings.TrimPrefix(srv.URL, "http") + "/link"})
		default:
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
		}
	})
	mux.HandleFunc("/link", func(w http.ResponseWriter, r *http.Request) {
		ws, err := NewServerWSConn(w, r)
		if err != nil {
			return
		}
		switch opened.Load() {
		case 3:
			ws.Drop()
		case 4:
			_ = ws.Close()
		default:
			_ = ws.WriteJSON(map[string]any{"type": "disconnect"})
			_, _ = ws.ReadMessage(r.Context())
			ws.Drop()
		}
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	var lost atomic.Int32
	app := &SlackApp{APIBaseURL: srv.URL, AppTokenVaultRef: "vault:slack", Vault: oneSecret("xapp-test"), HTTPClient: srv.Client(),
		Lost: func(error) { lost.Add(1) }}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := app.RunSocketMode(ctx); !errors.Is(err, ErrSlackRefused) {
		t.Fatalf("RunSocketMode = %v, want the refusal", err)
	}
	if opened.Load() != 6 || lost.Load() != 1 {
		t.Fatalf("opened %d connections and told %d times, want 6 and once", opened.Load(), lost.Load())
	}
}
