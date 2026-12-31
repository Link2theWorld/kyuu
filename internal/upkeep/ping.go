package upkeep

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// CheckPingURL returns the address in the form that Ping takes, or an error that does not repeat it.
func CheckPingURL(raw string) (string, error) {
	// The address is a secret: no error may quote it, its path or its query.
	if len(raw) == 0 || strings.ContainsFunc(raw, unicode.IsControl) {
		return "", errors.New("upkeep: invalid ping address")
	}
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > 2048 || strings.IndexFunc(s, unicode.IsSpace) >= 0 {
		return "", errors.New("upkeep: invalid ping address")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.Contains(s, "#") {
		return "", errors.New("upkeep: invalid ping address")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", errors.New("upkeep: invalid ping address")
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return s, nil
	case "http":
		if localPingHost(u.Hostname()) {
			return s, nil
		}
		return "", errors.New("upkeep: http ping needs a local host")
	default:
		return "", errors.New("upkeep: ping address must use https, or http to a local host")
	}
}

// Ping asks the address once.
func Ping(ctx context.Context, client *http.Client, address string) error {
	addr, err := CheckPingURL(address)
	if err != nil {
		return err
	}
	var c *http.Client
	if client == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	} else {
		copy := *client
		if copy.Timeout <= 0 || copy.Timeout > 10*time.Second {
			copy.Timeout = 10 * time.Second
		}
		c = &copy
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("upkeep: too many redirects")
		}
		if len(via) > 0 {
			first := via[0].URL
			if !strings.EqualFold(req.URL.Scheme, first.Scheme) || !strings.EqualFold(req.URL.Host, first.Host) || req.URL.User != nil {
				return errors.New("upkeep: redirect to another host or scheme")
			}
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		return errors.New("upkeep: invalid ping address")
	}
	req.Header.Set("User-Agent", "kyuu")
	resp, err := c.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return errors.New("upkeep: ping request failed")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("upkeep: ping status %d", resp.StatusCode)
	}
	return nil
}

func localPingHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		addr := ip.Unmap()
		return addr.IsLoopback() || addr.IsPrivate()
	}
	h := strings.ToLower(host)
	if h == "localhost" {
		return true
	}
	for _, suffix := range []string{".local", ".lan", ".internal", ".home.arpa"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}
