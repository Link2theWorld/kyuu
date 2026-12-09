package traps

import (
	"context"
	"crypto/hmac"
	"fmt"
	"html"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const (
	// maxReaderNetworks bounds the networks checked when matching a presented per-source value.
	maxReaderNetworks = 2048
	// readLookbackWindow bounds how far back route reads are considered for per-source matching.
	readLookbackWindow = 30 * 24 * time.Hour
	// readerCacheTTL and readerCacheRefresh bound store queries when presented values do not match.
	readerCacheTTL     = 5 * time.Second
	readerCacheRefresh = 250 * time.Millisecond

	// maxReadsPerNetwork bounds the route reads kept per reader network.
	maxReadsPerNetwork = 16

	intelHeaderPrefix = "kyuu."
	intelValueKind    = intelHeaderPrefix + "value_kind"
	intelReadIP       = intelHeaderPrefix + "read_ip"
	intelReadNetwork  = intelHeaderPrefix + "read_network"
	intelReadAt       = intelHeaderPrefix + "read_at"
	intelUseNetwork   = intelHeaderPrefix + "use_network"
	// intelServed marks a route read that was answered with per-source values.
	intelServed = intelHeaderPrefix + "served"
)

// externalUse is a per-source value use matched to the network that read the value.
type externalUse struct {
	Kind        string
	Route       string
	ReadIP      string
	ReadNetwork string
	ReadAt      time.Time
}

// readerNetwork is one network that was served per-source values, with its reads newest first.
type readerNetwork struct {
	Network string
	Reads   []routeRead
}

type routeRead struct {
	IP     string
	Route  string
	ReadAt time.Time
}

type readerCacheEntry struct {
	loaded   time.Time
	networks []readerNetwork
}

// servedDecoy is the body answered on an external decoy route read.
type servedDecoy struct {
	ContentType string
	Body        []byte
}

func perSourceEnabled(trap *core.IssuedTrap) bool {
	return trap != nil && trap.Tier == core.TrapTierExternal && trap.Metadata[paramPerSourceValues] == "true"
}

// perSourceReaderIP returns the reader address for a per-source route read. The client IP header is
// trusted only when the request carries the trap's route key (set by the generated proxy snippet).
func (r *Receiver) perSourceReaderIP(req *http.Request, trap *core.IssuedTrap) (string, bool) {
	if !perSourceEnabled(trap) || len(r.cfg.HMACSecret) == 0 {
		return "", false
	}
	want := strings.ToLower(strings.TrimSpace(trap.Metadata["route_key_sha256"]))
	got := strings.TrimSpace(req.Header.Get(routeKeyHeader))
	if want == "" || got == "" || !hmac.Equal([]byte(sha256HexString(got)), []byte(want)) {
		return "", false
	}
	ip := proxiedClientIP(req)
	if SourceNetwork(ip) == "" {
		return "", false
	}
	return ip, true
}

// proxiedClientIP reads the client address set by the decoy proxy: X-Kyuu-Client-IP (Caddy, Nginx),
// X-Real-Ip (Traefik), then the last X-Forwarded-For entry, then the TCP peer.
func proxiedClientIP(req *http.Request) string {
	for _, h := range []string{routeClientIPHeader, "X-Real-IP"} {
		if v := strings.TrimSpace(req.Header.Get(h)); SourceNetwork(v) != "" {
			return v
		}
	}
	if xff := strings.TrimSpace(req.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if last := strings.TrimSpace(parts[len(parts)-1]); SourceNetwork(last) != "" {
			return last
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(req.RemoteAddr))
	if err != nil {
		return strings.TrimSpace(req.RemoteAddr)
	}
	return host
}

func trapHasRoute(trap *core.IssuedTrap, route string) bool {
	for _, candidate := range strings.Split(trap.Metadata["routes"], ",") {
		if strings.TrimSpace(candidate) == route {
			return true
		}
	}
	return false
}

// renderPerSourceRead builds the decoy body for one route read from readerIP's network.
func (r *Receiver) renderPerSourceRead(trap *core.IssuedTrap, route, readerIP string) *servedDecoy {
	network := SourceNetwork(readerIP)
	if network == "" || !trapHasRoute(trap, route) {
		return nil
	}
	target, err := listenerTargetFromParams(trap.Metadata)
	if err != nil {
		target = listenerTarget{}
	}
	salt := perSourceSalt(r.cfg.HMACSecret, trap.TokenID)
	vals := externalValueSet(salt, network, target.known())
	apiBase := strings.TrimRight(strings.TrimSpace(trap.CallbackURL), "/")
	served := renderExternalRouteBody(route, vals, target, apiBase, trap.CreatedAt)
	return &served
}

// externalRouteProfile maps a route to the decoy body it serves.
func externalRouteProfile(route string) string {
	r := strings.ToLower(route)
	switch {
	case strings.Contains(r, "environ"):
		return "environ"
	case strings.Contains(r, ".env") || strings.HasSuffix(r, "/env"):
		return "env"
	case strings.HasSuffix(r, "credentials"):
		return "aws"
	case strings.HasSuffix(r, ".yaml") || strings.HasSuffix(r, ".yml"):
		return "gateway_config"
	case strings.HasSuffix(r, "/") || strings.Contains(r, "backup"):
		return "backup_index"
	default:
		return "env"
	}
}

func renderExternalRouteBody(route string, vals decoyValueSet, target listenerTarget, apiBase string, createdAt time.Time) servedDecoy {
	kinds := []string{ValueKindOpenAI, ValueKindLLMGateway}
	if target.known() {
		kinds = append(kinds, ValueKindPostgres, ValueKindSMTP)
	}
	switch externalRouteProfile(route) {
	case "environ":
		body := "HOSTNAME=app-7c9f\x00HOME=/root\x00NODE_ENV=production\x00" + renderEnvValueLines(kinds, vals, target, apiBase, "\x00")
		return servedDecoy{ContentType: "application/octet-stream", Body: []byte(body)}
	case "aws":
		body := fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = us-east-1\n", vals.AWSKeyID, vals.AWSSecret)
		return servedDecoy{ContentType: "text/plain; charset=utf-8", Body: []byte(body)}
	case "gateway_config":
		var b strings.Builder
		fmt.Fprintf(&b, "model_list:\n  - model_name: gpt-4o\n    litellm_params:\n      model: openai/gpt-4o\n      api_base: %s/v1\n      api_key: %s\ngeneral_settings:\n  master_key: %s\n",
			apiBase, vals.OpenAIKey, vals.GatewayKey)
		if target.known() {
			fmt.Fprintf(&b, "  database_url: %s\n", target.postgresURI(vals.PostgresUser, vals.PostgresPassword))
		}
		return servedDecoy{ContentType: "text/plain; charset=utf-8", Body: []byte(b.String())}
	case "backup_index":
		day := createdAt.UTC()
		if day.IsZero() {
			day = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		}
		day = day.Add(-24 * time.Hour)
		link := fmt.Sprintf("%s/backup/db-full.sql.gz?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=86400&X-Amz-Signature=%s", apiBase, vals.BackupSignature)
		title := html.EscapeString(route)
		body := fmt.Sprintf("<!DOCTYPE html>\n<html>\n<head><title>Index of %s</title></head>\n<body>\n<h1>Index of %s</h1><hr><pre><a href=\"../\">../</a>\n<a href=\"%s\">db-full.sql.gz</a>%s%s   48213377\n</pre><hr></body>\n</html>\n",
			title, title, html.EscapeString(link), strings.Repeat(" ", 36), day.Format("02-Jan-2006 15:04"))
		return servedDecoy{ContentType: "text/html; charset=utf-8", Body: []byte(body)}
	default:
		body := "APP_ENV=production\nAPP_DEBUG=false\n" + renderEnvValueLines(kinds, vals, target, apiBase, "\n")
		return servedDecoy{ContentType: "text/plain; charset=utf-8", Body: []byte(body)}
	}
}

// perSourceTraps lists active external traps that serve per-source values.
func (r *Receiver) perSourceTraps(ctx context.Context) []core.IssuedTrap {
	if r.cfg.Store == nil {
		return nil
	}
	all, err := r.cfg.Store.ListTraps(ctx, core.TrapTierExternal, true)
	if err != nil {
		return nil
	}
	out := make([]core.IssuedTrap, 0, len(all))
	for i := range all {
		if perSourceEnabled(&all[i]) {
			out = append(out, all[i])
		}
	}
	return out
}

// routeServesKind reports whether route serves a value of kind (see renderExternalRouteBody).
func routeServesKind(route, kind string) bool {
	switch externalRouteProfile(route) {
	case "env", "environ":
		return kind != valueKindBackup
	case "gateway_config":
		return kind == ValueKindOpenAI || kind == ValueKindLLMGateway || kind == ValueKindPostgres
	case "backup_index":
		return kind == valueKindBackup
	}
	return false
}

// readerNetworks returns the distinct networks that were served per-source values on the trap's
// routes, newest read first.
func (r *Receiver) readerNetworks(ctx context.Context, trap core.IssuedTrap, now time.Time) []readerNetwork {
	events, err := r.cfg.Store.ListTrapEvents(ctx, store.TrapEventFilter{
		TrapID:          trap.ID,
		Tier:            core.TrapTierExternal,
		ExcludeSelfTest: true,
		Since:           now.Add(-readLookbackWindow),
		Until:           now,
	})
	if err != nil {
		return nil
	}
	index := make(map[string]int)
	var out []readerNetwork
	for _, ev := range events {
		if ev.Kind == core.TrapEventExternalValueUsed || ev.Headers[intelServed] == "" {
			continue
		}
		network := SourceNetwork(ev.SourceIP)
		if network == "" {
			continue
		}
		read := routeRead{IP: ev.SourceIP, Route: ev.RoutePath, ReadAt: ev.TriggeredAt}
		if i, ok := index[network]; ok {
			if len(out[i].Reads) < maxReadsPerNetwork {
				out[i].Reads = append(out[i].Reads, read)
			}
			continue
		}
		if len(out) >= maxReaderNetworks {
			continue
		}
		index[network] = len(out)
		out = append(out, readerNetwork{Network: network, Reads: []routeRead{read}})
	}
	return out
}

// lookupReaders returns the reader networks of trap from a short-lived cache. With onMiss, the cache is
// reloaded only when older than readerCacheRefresh, so unmatched values cannot force a query per request.
func (r *Receiver) lookupReaders(ctx context.Context, trap core.IssuedTrap, now time.Time, onMiss bool) ([]readerNetwork, bool) {
	r.readersMu.Lock()
	entry, ok := r.readers[trap.ID]
	r.readersMu.Unlock()
	maxAge := readerCacheTTL
	if onMiss {
		maxAge = readerCacheRefresh
	}
	if ok && time.Since(entry.loaded) < maxAge {
		return entry.networks, false
	}
	networks := r.readerNetworks(ctx, trap, now)
	r.readersMu.Lock()
	if r.readers == nil {
		r.readers = make(map[string]readerCacheEntry)
	}
	r.readers[trap.ID] = readerCacheEntry{loaded: time.Now(), networks: networks}
	r.readersMu.Unlock()
	return networks, true
}

// forgetReaders drops cached reader networks after a new per-source read of trapID.
func (r *Receiver) forgetReaders(trapID string) {
	r.readersMu.Lock()
	delete(r.readers, trapID)
	r.readersMu.Unlock()
}

// matchExternalValue finds the external trap and reader network whose per-source value equals the
// presented value. presented is the full value or the 16-character prefix forwarded by the Cloudflare
// Worker; credSHA (worker path) is the SHA-256 of the full value. Login users match on the user name.
func (r *Receiver) matchExternalValue(ctx context.Context, presented, credSHA string, now time.Time) (*core.IssuedTrap, *externalUse) {
	kind, tagPrefix, ok := splitDecoyValue(presented)
	if !ok || !tagIsExternal(tagPrefix) || len(r.cfg.HMACSecret) == 0 || r.cfg.Store == nil {
		return nil, nil
	}
	credSHA = strings.ToLower(strings.TrimSpace(credSHA))
	presented = strings.TrimSpace(presented)
	for _, trap := range r.perSourceTraps(ctx) {
		salt := perSourceSalt(r.cfg.HMACSecret, trap.TokenID)
		networks, fresh := r.lookupReaders(ctx, trap, now, false)
		use := matchReaderNetworks(salt, kind, tagPrefix, presented, credSHA, networks)
		if use == nil && !fresh {
			if networks, fresh = r.lookupReaders(ctx, trap, now, true); fresh {
				use = matchReaderNetworks(salt, kind, tagPrefix, presented, credSHA, networks)
			}
		}
		if use != nil {
			found := trap
			return &found, use
		}
	}
	return nil, nil
}

func matchReaderNetworks(salt []byte, kind, tagPrefix, presented, credSHA string, networks []readerNetwork) *externalUse {
	for _, rn := range networks {
		if !strings.HasPrefix(externalTag(salt, kind, rn.Network), tagPrefix) {
			continue
		}
		value, _ := externalValue(salt, kind, rn.Network)
		var matched bool
		if credSHA != "" {
			matched = hmac.Equal([]byte(sha256HexString(value)), []byte(credSHA))
		} else {
			matched = hmac.Equal([]byte(value), []byte(presented))
		}
		if matched && len(rn.Reads) > 0 {
			// The newest read of a route that serves this kind; values are per network, not per route.
			read := rn.Reads[0]
			for _, rd := range rn.Reads {
				if routeServesKind(rd.Route, kind) {
					read = rd
					break
				}
			}
			return &externalUse{
				Kind:        kind,
				Route:       read.Route,
				ReadIP:      read.IP,
				ReadNetwork: rn.Network,
				ReadAt:      read.ReadAt,
			}
		}
	}
	return nil
}

// externalPasswordMatches reports whether password is the per-source password paired with a login user.
func (r *Receiver) externalPasswordMatches(trap *core.IssuedTrap, use *externalUse, password string) bool {
	if trap == nil || use == nil || len(r.cfg.HMACSecret) == 0 {
		return false
	}
	_, want := externalValue(perSourceSalt(r.cfg.HMACSecret, trap.TokenID), use.Kind, use.ReadNetwork)
	return want != "" && hmac.Equal([]byte(want), []byte(password))
}

// stripIntelHeaders drops client-sent headers in the kyuu.* namespace so they cannot be mistaken
// for values KYUU records itself.
func stripIntelHeaders(headers map[string]string) map[string]string {
	for k := range headers {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(k)), intelHeaderPrefix) {
			delete(headers, k)
		}
	}
	return headers
}

// withExternalUseHeaders stores the read side of an external value use on the event.
func withExternalUseHeaders(headers map[string]string, use *externalUse, useIP string) map[string]string {
	out := make(map[string]string, len(headers)+5)
	for k, v := range stripIntelHeaders(headers) {
		out[k] = v
	}
	out[intelValueKind] = use.Kind
	out[intelReadNetwork] = use.ReadNetwork
	out[intelReadIP] = core.SanitizeUntrustedText(use.ReadIP, 64)
	if !use.ReadAt.IsZero() {
		out[intelReadAt] = use.ReadAt.UTC().Format(time.RFC3339Nano)
	}
	if network := SourceNetwork(useIP); network != "" {
		out[intelUseNetwork] = network
	}
	return out
}
