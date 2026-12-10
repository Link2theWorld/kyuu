package ad

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// maxLDAPMessageBytes caps one LDAP message (one search entry or result) read from a directory server.
// The BER library default is 2 GiB.
const maxLDAPMessageBytes = 32 << 20

func init() {
	ber.MaxPacketLengthBytes = maxLDAPMessageBytes
}

// Session is an open, bound directory connection. Its only directory operation is Search.
type Session interface {
	Searcher
	Close() error
}

// ConnInfo describes how a session is protected. It holds no directory data.
type ConnInfo struct {
	TLSMode    string `json:"tls_mode"`
	TLSVersion string `json:"tls_version,omitempty"`
	Verified   bool   `json:"certificate_verified"`
}

// Connection stages reported by StageError.
const (
	StageConfig   = "config"
	StageConnect  = "connect"
	StageStartTLS = "starttls"
	StageBind     = "bind"
)

// StageError reports which connection stage failed. Its message never contains the password.
type StageError struct {
	Stage string
	Code  int // LDAP result code when the server answered, else 0
	Err   error
}

func (e *StageError) Error() string { return "ad: " + e.Stage + ": " + e.Detail() }

// Detail returns the cleaned cause without the stage prefix.
func (e *StageError) Detail() string {
	if e.Err == nil {
		return "failed"
	}
	return cleanText(e.Err.Error(), 300)
}

func (e *StageError) Unwrap() error { return e.Err }

const maxCACertBytes = 1 << 20

// Dial connects to d.LDAPURL, negotiates TLS (LDAPS or StartTLS unless plaintext is explicitly
// allowed), and performs a simple bind. The dialer uses the system routing table and never binds
// to a specific local address or interface.
func Dial(ctx context.Context, d core.ADDomainConfig, password string) (Session, ConnInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, ConnInfo{}, err
	}
	if password == "" {
		return nil, ConnInfo{}, &StageError{Stage: StageConfig, Err: errors.New("empty bind password")}
	}
	u, err := url.Parse(strings.TrimSpace(d.LDAPURL))
	if err != nil || u.Hostname() == "" {
		return nil, ConnInfo{}, &StageError{Stage: StageConfig, Err: errors.New("invalid ldap_url")}
	}
	mode := d.TLSMode()
	if mode == "plaintext" && !d.AllowPlaintext {
		return nil, ConnInfo{}, &StageError{Stage: StageConfig, Err: errors.New("plaintext LDAP is not allowed")}
	}
	tlsCfg, err := tlsConfig(d, u.Hostname())
	if err != nil {
		return nil, ConnInfo{}, &StageError{Stage: StageConfig, Err: err}
	}
	dialer := &net.Dialer{Timeout: d.EffectiveTimeout()}
	conn, err := ldap.DialURL(strings.ToLower(u.Scheme)+"://"+u.Host, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, ConnInfo{}, &StageError{Stage: StageConnect, Err: err}
	}
	return bindSession(ctx, conn, d, mode, tlsCfg, password)
}

func tlsConfig(d core.ADDomainConfig, host string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	path := strings.TrimSpace(d.CACertPath)
	if path == "" {
		return cfg, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read ca_cert_path: %w", err)
	}
	defer f.Close()
	pemBytes, err := io.ReadAll(io.LimitReader(f, maxCACertBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read ca_cert_path: %w", err)
	}
	if len(pemBytes) > maxCACertBytes {
		return nil, errors.New("ca_cert_path is larger than 1 MiB")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("ca_cert_path holds no PEM certificate")
	}
	cfg.RootCAs = pool
	return cfg, nil
}

// bindSession upgrades conn with StartTLS when configured and performs the simple bind.
func bindSession(ctx context.Context, conn *ldap.Conn, d core.ADDomainConfig, mode string, tlsCfg *tls.Config, password string) (Session, ConnInfo, error) {
	timeout := d.EffectiveTimeout()
	conn.SetTimeout(timeout)
	if mode == "starttls" {
		if err := conn.StartTLS(tlsCfg); err != nil {
			_ = conn.Close()
			return nil, ConnInfo{}, &StageError{Stage: StageStartTLS, Code: resultCode(err), Err: err}
		}
	}
	if err := conn.Bind(strings.TrimSpace(d.BindDN), password); err != nil {
		_ = conn.Close()
		return nil, ConnInfo{}, &StageError{Stage: StageBind, Code: resultCode(err), Err: err}
	}
	info := ConnInfo{TLSMode: mode}
	if st, ok := conn.TLSConnectionState(); ok {
		info.TLSVersion = tls.VersionName(st.Version)
		info.Verified = len(st.VerifiedChains) > 0
	}
	s := &ldapSession{conn: conn, timeout: timeout, done: make(chan struct{})}
	go s.closeOnCancel(ctx)
	return s, info, nil
}

func resultCode(err error) int {
	var le *ldap.Error
	if errors.As(err, &le) && le.ResultCode < ldap.ErrorNetwork {
		return int(le.ResultCode)
	}
	return 0
}

type ldapSession struct {
	conn    *ldap.Conn
	timeout time.Duration
	done    chan struct{}
	once    sync.Once
}

func (s *ldapSession) closeOnCancel(ctx context.Context) {
	select {
	case <-ctx.Done():
		_ = s.Close()
	case <-s.done:
	}
}

// Close drops the connection.
func (s *ldapSession) Close() error {
	var err error
	s.once.Do(func() {
		close(s.done)
		err = s.conn.Close()
	})
	return err
}

// Search runs one search request, with the paged-results control when req.PageSize > 0.
func (s *ldapSession) Search(ctx context.Context, req SearchRequest) (SearchPage, error) {
	if err := ctx.Err(); err != nil {
		return SearchPage{}, err
	}
	scope := ldap.ScopeWholeSubtree
	if req.Scope == ScopeBase {
		scope = ldap.ScopeBaseObject
	}
	var controls []ldap.Control
	var paging *ldap.ControlPaging
	if req.PageSize > 0 {
		paging = ldap.NewControlPaging(uint32(req.PageSize))
		if len(req.Cookie) > 0 {
			paging.SetCookie(req.Cookie)
		}
		controls = append(controls, paging)
	}
	timeLimit := int(s.timeout / time.Second)
	sr := ldap.NewSearchRequest(req.BaseDN, scope, ldap.NeverDerefAliases, 0, timeLimit, false,
		req.Filter, append([]string(nil), req.Attributes...), controls)
	res, err := s.conn.Search(sr)
	if err != nil {
		return SearchPage{}, mapSearchError(err)
	}
	page := SearchPage{Entries: make([]Entry, 0, len(res.Entries))}
	for _, e := range res.Entries {
		page.Entries = append(page.Entries, convertEntry(e))
	}
	if paging != nil {
		if c := ldap.FindControl(res.Controls, ldap.ControlTypePaging); c != nil {
			if pc, ok := c.(*ldap.ControlPaging); ok && len(pc.Cookie) > 0 {
				page.Cookie = append([]byte(nil), pc.Cookie...)
			}
		}
	}
	return page, nil
}

func mapSearchError(err error) error {
	var le *ldap.Error
	if errors.As(err, &le) && le.ResultCode < ldap.ErrorNetwork {
		msg := ""
		if le.Err != nil {
			msg = cleanText(le.Err.Error(), 200)
		}
		return &ResultError{Code: int(le.ResultCode), Message: msg}
	}
	return fmt.Errorf("ad: search: %s", cleanText(err.Error(), 300))
}

func convertEntry(e *ldap.Entry) Entry {
	out := Entry{DN: e.DN, Attrs: make(map[string][][]byte, len(e.Attributes))}
	for _, a := range e.Attributes {
		name := strings.ToLower(a.Name)
		out.Attrs[name] = append(out.Attrs[name], a.ByteValues...)
	}
	return out
}
