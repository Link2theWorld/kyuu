package core

import (
	"net/http"
	"strings"
	"time"
)

// SameServer returns a copy of client, or a new one with timeout, that follows a redirect only on the same server. Whoever
// answers must not choose whom KYUU calls next: the console takes a request from this computer for one of its owner, and the
// headers can carry a key.
func SameServer(client *http.Client, timeout time.Duration) *http.Client {
	c := &http.Client{Timeout: timeout}
	if client != nil {
		*c = *client
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		from, to := via[0].URL, req.URL
		same := strings.EqualFold(from.Host, to.Host) && from.Scheme == to.Scheme
		encrypted := strings.EqualFold(from.Hostname(), to.Hostname()) && from.Scheme == "http" && to.Scheme == "https"
		if !same && !encrypted || len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return c
}
