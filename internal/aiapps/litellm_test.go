package aiapps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

const intruderRawKey = "sk-kyuu-test-intruder-minted-0001"

func newLiteLLMClient(t *testing.T, baseURL string) *LiteLLM {
	t.Helper()
	c, err := NewLiteLLM(Config{BaseURL: baseURL, APIKey: testMasterKey, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewLiteLLM: %v", err)
	}
	return c
}

func intruderKey() fakeKey {
	exp := "2030-02-27T03:10:00Z"
	return fakeKey{Alias: "tmp-a", UserID: "svc-x", TeamID: "team-kyuu-test", CreatedBy: "intruder-7", Expires: &exp,
		Metadata: map[string]any{"note": "kyuu-fixture-metadata"}}
}

func TestLiteLLMBlockUnblockRoundTrip(t *testing.T) {
	for _, flavor := range []litellmFlavor{litellm155, litellm1113} {
		t.Run(flavor.String(), func(t *testing.T) {
			fake := newFakeLiteLLM(flavor)
			h := fake.addKey(intruderRawKey, intruderKey())
			original := fake.key(h)
			c := newLiteLLMClient(t, fake.start(t).URL)
			ctx := context.Background()

			st, err := c.BlockKey(ctx, h)
			if err != nil {
				t.Fatalf("BlockKey: %v", err)
			}
			want := KeyState{TokenHash: h, Blocked: true, KeyAlias: "tmp-a", UserID: "svc-x", TeamID: "team-kyuu-test",
				Expires: "2030-02-27T03:10:00Z"}
			if flavor >= litellm155 {
				want.CreatedBy = "intruder-7"
			}
			if flavor == litellm1113 {
				want.Status = "active"
			}
			if st != want {
				t.Fatalf("KeyState:\n got %+v\nwant %+v", st, want)
			}
			if k := fake.key(h); k.Blocked == nil || !*k.Blocked {
				t.Fatal("key not blocked")
			}
			if err := c.UnblockKey(ctx, h); err != nil {
				t.Fatalf("UnblockKey: %v", err)
			}
			restored := fake.key(h)
			if restored.Blocked == nil || *restored.Blocked {
				t.Fatal("key still blocked")
			}
			// blocked=null and blocked=false both mean "not blocked"; everything else is unchanged.
			restored.Blocked, original.Blocked = nil, nil
			if !reflect.DeepEqual(restored, original) {
				t.Fatalf("key changed beyond blocked:\n got %+v\nwant %+v", restored, original)
			}
			wantReqs := []string{"GET /key/info", "POST /key/block", "GET /key/info", "GET /key/info", "POST /key/unblock", "GET /key/info"}
			if got := fake.requests(); !reflect.DeepEqual(got, wantReqs) {
				t.Fatalf("requests:\n got %q\nwant %q", got, wantReqs)
			}
			sent, changedBy := fake.received()
			for _, k := range sent {
				if k != h {
					t.Fatalf("sent key %q, want only the stored hash", k)
				}
			}
			if len(changedBy) != 2 {
				t.Fatalf("litellm-changed-by seen %d times, want 2", len(changedBy))
			}
			for _, by := range changedBy {
				if by != litellmChangedBy {
					t.Fatalf("litellm-changed-by = %q", by)
				}
			}
			out, _ := json.Marshal(st)
			if strings.Contains(string(out), "sk-") || strings.Contains(string(out), "kyuu-fixture-metadata") {
				t.Fatalf("KeyState carries sensitive fields: %s", out)
			}
		})
	}
}

func TestLiteLLMAlreadyInTargetState(t *testing.T) {
	fake := newFakeLiteLLM(litellm1113)
	k := intruderKey()
	blocked := true
	k.Blocked = &blocked
	h := fake.addKey(intruderRawKey, k)
	free := fake.addKey("sk-kyuu-test-unblocked-key-0002", fakeKey{Alias: "ci"})
	c := newLiteLLMClient(t, fake.start(t).URL)

	st, err := c.BlockKey(context.Background(), h)
	if err != nil {
		t.Fatalf("BlockKey: %v", err)
	}
	if !st.WasBlocked || !st.Blocked {
		t.Fatalf("expected an already-blocked state, got %+v", st)
	}
	if err := c.UnblockKey(context.Background(), free); err != nil {
		t.Fatalf("UnblockKey: %v", err)
	}
	for _, r := range fake.requests() {
		if strings.HasPrefix(r, "POST") {
			t.Fatalf("no write expected, got %q", fake.requests())
		}
	}
}

func TestLiteLLMUnknownOrDeletedKey(t *testing.T) {
	for _, flavor := range []litellmFlavor{litellm155, litellm1113} {
		t.Run(flavor.String(), func(t *testing.T) {
			fake := newFakeLiteLLM(flavor)
			c := newLiteLLMClient(t, fake.start(t).URL)
			missing := sha256Hex("sk-kyuu-test-never-issued")
			if _, err := c.BlockKey(context.Background(), missing); !errors.Is(err, ErrNotFound) {
				t.Fatalf("BlockKey: got %v, want ErrNotFound", err)
			}
			if err := c.UnblockKey(context.Background(), missing); !errors.Is(err, ErrNotFound) {
				t.Fatalf("UnblockKey: got %v, want ErrNotFound", err)
			}
		})
	}
	// LiteLLM >= 1.10x serves deleted keys from an archive with status "deleted".
	fake := newFakeLiteLLM(litellm1113)
	h := sha256Hex(intruderRawKey)
	k := intruderKey()
	fake.deleted[h] = &k
	st, err := newLiteLLMClient(t, fake.start(t).URL).BlockKey(context.Background(), h)
	if !errors.Is(err, ErrNotFound) || st.TokenHash != "" {
		t.Fatalf("deleted key: got %+v / %v, want ErrNotFound", st, err)
	}
	for _, r := range fake.requests() {
		if strings.HasPrefix(r, "POST") {
			t.Fatal("must not try to block a deleted key")
		}
	}
}

func TestLiteLLMBeforeBlockEndpoints(t *testing.T) {
	fake := newFakeLiteLLM(litellm147)
	h := fake.addKey(intruderRawKey, intruderKey())
	st, err := newLiteLLMClient(t, fake.start(t).URL).BlockKey(context.Background(), h)
	if !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "1.48.0") {
		t.Fatalf("got %v, want ErrUnsupported naming 1.48.0", err)
	}
	if st.TokenHash != h || st.WasBlocked {
		t.Fatalf("KeyState should mark the attempted write: %+v", st)
	}
	if k := fake.key(h); k.Blocked != nil {
		t.Fatal("key must be unchanged")
	}
}

func TestLiteLLMInvalidHashMakesNoRequest(t *testing.T) {
	fake := newFakeLiteLLM(litellm1113)
	c := newLiteLLMClient(t, fake.start(t).URL)
	valid := sha256Hex(intruderRawKey)
	bad := []string{
		intruderRawKey, "sk-" + valid, "", "abc", valid[:63], valid + "0", strings.Repeat("g", 64),
		valid[:32] + " " + valid[33:], "../" + valid[3:], valid[:60] + "%2F0", valid[:63] + "\x00",
	}
	for _, in := range bad {
		st, err := c.BlockKey(context.Background(), in)
		if !errors.Is(err, ErrInvalidArgument) || st.TokenHash != "" {
			t.Fatalf("BlockKey(%q): got %v, want ErrInvalidArgument", in, err)
		}
		if err := c.UnblockKey(context.Background(), in); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("UnblockKey(%q): got %v, want ErrInvalidArgument", in, err)
		}
		if in != "" && strings.Contains(err.Error(), in) {
			t.Fatalf("error echoes the input: %v", err)
		}
	}
	if n := len(fake.requests()); n != 0 {
		t.Fatalf("invalid hashes reached the server (%d requests)", n)
	}
}

func TestLiteLLMHashIsNormalised(t *testing.T) {
	fake := newFakeLiteLLM(litellm1113)
	h := fake.addKey(intruderRawKey, intruderKey())
	c := newLiteLLMClient(t, fake.start(t).URL)
	st, err := c.BlockKey(context.Background(), "  "+strings.ToUpper(h)+"\n")
	if err != nil {
		t.Fatalf("BlockKey: %v", err)
	}
	if st.TokenHash != h {
		t.Fatalf("TokenHash = %q, want lowercase %q", st.TokenHash, h)
	}
	sent, _ := fake.received()
	for _, k := range sent {
		if k != h {
			t.Fatalf("sent %q, want lowercase hash", k)
		}
	}
}

func TestLiteLLMWriteFailureKeepsState(t *testing.T) {
	fake := newFakeLiteLLM(litellm155)
	h := fake.addKey(intruderRawKey, intruderKey())
	srv := httptest.NewServer(failOnce(fake, http.MethodPost, "/key/block", http.StatusServiceUnavailable))
	t.Cleanup(srv.Close)
	c := newLiteLLMClient(t, srv.URL)
	st, err := c.BlockKey(context.Background(), h)
	if !errors.Is(err, ErrServer) || st.TokenHash != h || st.WasBlocked {
		t.Fatalf("got %+v / %v; want ErrServer with the attempted state", st, err)
	}
	if _, err := c.BlockKey(context.Background(), h); err != nil {
		t.Fatalf("retry BlockKey: %v", err)
	}
}

func TestLiteLLMWrongMasterKey(t *testing.T) {
	fake := newFakeLiteLLM(litellm1113)
	h := fake.addKey(intruderRawKey, intruderKey())
	c, err := NewLiteLLM(Config{BaseURL: fake.start(t).URL, APIKey: "sk-kyuu-test-wrong-master"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.BlockKey(context.Background(), h)
	if !errors.Is(err, ErrUnauthorized) || strings.Contains(err.Error(), "sk-kyuu-test-wrong-master") {
		t.Fatalf("got %v, want ErrUnauthorized without the key", err)
	}
}

func TestLiteLLMFindKeyByFingerprint(t *testing.T) {
	for _, flavor := range []litellmFlavor{litellm155, litellm1113} {
		t.Run(flavor.String(), func(t *testing.T) {
			fake := newFakeLiteLLM(flavor)
			want := fake.addKey(intruderRawKey, intruderKey())
			for i := 0; i < 230; i++ {
				fake.addKey(fmt.Sprintf("sk-kyuu-test-other-%04d", i), fakeKey{Alias: "other"})
			}
			c := newLiteLLMClient(t, fake.start(t).URL)
			ctx := context.Background()

			got, err := c.FindKeyByFingerprint(ctx, strings.ToUpper(KeyFingerprint(want)))
			if err != nil || got != want {
				t.Fatalf("FindKeyByFingerprint = %q, %v; want %q", got, err, want)
			}
			if n := strings.Count(strings.Join(fake.requests(), "\n"), "GET /key/list"); n != 3 {
				t.Errorf("listed %d pages, want 3", n)
			}
			if _, err := c.FindKeyByFingerprint(ctx, "0000000000000000"); !errors.Is(err, ErrNotFound) {
				t.Errorf("unknown fingerprint: %v", err)
			}
			for _, bad := range []string{"", "abc", "zzzzzzzzzzzzzzzz", KeyFingerprint(want) + "00"} {
				if _, err := c.FindKeyByFingerprint(ctx, bad); !errors.Is(err, ErrInvalidArgument) {
					t.Errorf("fingerprint %q: %v", bad, err)
				}
			}
		})
	}
}

func TestLiteLLMFindKeyByFingerprintNeedsKeyList(t *testing.T) {
	fake := newFakeLiteLLM(litellm147)
	h := fake.addKey(intruderRawKey, intruderKey())
	c := newLiteLLMClient(t, fake.start(t).URL)
	if _, err := c.FindKeyByFingerprint(context.Background(), KeyFingerprint(h)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("LiteLLM without /key/list: %v", err)
	}
}
