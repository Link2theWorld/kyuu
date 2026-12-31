package collectors

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// A firewall that drops the packets answers none of the ports. The wait is one timeout, not one for each port.
func TestExternalProbeWaitsOnceForSilentPorts(t *testing.T) {
	c := &ExternalViewCollector{ProbePorts: []int{22, 80, 443, 3306, 5432, 6379, 8080, 9000}}
	c.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		if addr == "203.0.113.9:443" || addr == "203.0.113.9:22" {
			here, _ := net.Pipe()
			return here, nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	began := time.Now()
	open, _, err := c.queryExternalProbe(t.Context(), core.ExternalViewConfig{}, "203.0.113.9", time.Second, began)
	if err != nil || !slices.Equal(open, []int{22, 443}) {
		t.Fatalf("open ports %v, %v", open, err)
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Fatalf("took %v", took)
	}
}
