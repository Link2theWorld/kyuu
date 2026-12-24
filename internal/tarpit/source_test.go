package tarpit

import (
	"fmt"
	"reflect"
	"testing"
	"time"
)

// A client with IPv6 can take another address of its /64 for every request.
func TestAddressesOfOneClient(t *testing.T) {
	guess := func(address func(i int) string) DetectionAssessment {
		d := NewCadenceDetector(DetectorConfig{ProductionAccessLogMode: true})
		var last DetectionAssessment
		for i := range 20 {
			source := address(i)
			last = d.Observe(ProbeObservation{
				SourceIP: source, Timestamp: time.Date(2026, 4, 20, 14, 0, i, 0, time.UTC),
				Method: "GET", Path: fmt.Sprintf("/backup-%d.zip", i),
			})
			d.RecordResponseStatus(source, 404)
		}
		return last
	}
	one := guess(func(int) string { return "2001:db8:1:2::1" })
	many := guess(func(i int) string { return fmt.Sprintf("2001:db8:1:2::%x", i+1) })
	apart := guess(func(i int) string { return fmt.Sprintf("2001:db8:1:%x::1", i+1) })
	if one.Label == LabelBackgroundProbe {
		t.Fatalf("one address: %+v", one)
	}
	if !reflect.DeepEqual(many, one) {
		t.Errorf("an address for every request: %+v, want %+v", many, one)
	}
	if apart.WindowRequests != 1 {
		t.Errorf("a network for every request: %+v, want one request", apart)
	}
}

func TestModelCallsOfOneClient(t *testing.T) {
	eng, err := NewEngine(EngineConfig{
		Isolation: IsolationOptions{AllowUnisolatedDevTest: true}, Seed: "test",
		PerIPMaxLLMCalls: 2, PerIPDailyTokenCap: 1000, DailyTokenCap: 100_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for i := range 10 {
		if ok, _ := eng.tryReserveLLMBudget(time.Date(2026, 4, 20, 14, 0, i, 0, time.UTC), fmt.Sprintf("2001:db8:1:2::%x", i+1), 10); ok {
			calls++
		}
	}
	if calls != 2 {
		t.Errorf("%d calls of the model for one client, want 2", calls)
	}
}
