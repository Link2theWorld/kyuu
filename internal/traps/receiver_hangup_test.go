package traps

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// slowNotifier takes its time, like a message to a chat service after an AI explained the alert.
type slowNotifier struct{ sent chan error }

func (n slowNotifier) ID() string { return "slow" }
func (n slowNotifier) Notify(ctx context.Context, _ core.NotificationEvent) error {
	select {
	case <-ctx.Done():
	case <-time.After(300 * time.Millisecond):
	}
	n.sent <- ctx.Err()
	return ctx.Err()
}

// A decoy answers at once, and the end of the request does not stop the alert about it.
func TestTheAlertOutlivesTheRequest(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	n := slowNotifier{sent: make(chan error, 1)}
	rec, err := NewReceiver(ReceiverConfig{Store: st, Notifiers: []core.Notifier{n}, HMACSecret: []byte("kyuu-test-hmac-secret-32-bytes-ok")})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rec)
	defer srv.Close()
	bundle, err := PlanBundle(t.Context(), PlanOptions{Store: st, Specs: []core.TrapSpec{
		{PluginID: PluginIDFakeEnv, Host: "host-01", Location: "/home/old/.env.bak", CallbackURL: srv.URL},
	}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Get(srv.URL + "/canary/internal/" + bundle.Traps[0].TokenID)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if len(n.sent) > 0 {
		t.Error("the decoy answered after the alert was sent, which gives it away")
	}
	select {
	case err := <-n.sent:
		if err != nil {
			t.Errorf("the alert was given up: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no alert")
	}
}

// While the database is being compacted a decoy answers late, and whoever used it may hang up before that.
func TestAHangUpHidesNoIntrusion(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rec, err := NewReceiver(ReceiverConfig{Store: st, HMACSecret: []byte("kyuu-test-hmac-secret-32-bytes-ok")})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := PlanBundle(t.Context(), PlanOptions{Store: st, Specs: []core.TrapSpec{
		{PluginID: PluginIDFakeEnv, Host: "host-01", Location: "/home/old/.env.bak", CallbackURL: "http://192.0.2.1"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	gone, hangUp := context.WithCancel(t.Context())
	hangUp()
	req := httptest.NewRequest(http.MethodGet, "/canary/internal/"+bundle.Traps[0].TokenID, nil)
	rec.ServeHTTP(httptest.NewRecorder(), req.WithContext(gone))
	if n := len(rec.ActiveIntrusions()); n != 1 {
		t.Errorf("%d intrusions", n)
	}
}
