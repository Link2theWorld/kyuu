package dashboard

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
)

// peer is the program at the other end of a connection.
type peer struct {
	here, there netip.AddrPort
	once        sync.Once
	service     bool
}

type peerKey struct{}

// ConnContext lets OnThisComputer see which account a connection comes from. An http.Server in front of a handler that
// asks OnThisComputer needs it.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	here, ok := c.LocalAddr().(*net.TCPAddr)
	there, ok2 := c.RemoteAddr().(*net.TCPAddr)
	if !ok || !ok2 {
		return ctx
	}
	return context.WithValue(ctx, peerKey{}, &peer{here: here.AddrPort(), there: there.AddrPort()})
}

// fromService reports whether r comes from a service of this computer, such as nginx, and not from a person. A proxy that
// adds no header is known by nothing else. Only Linux tells, so it is false where nobody knows.
func fromService(r *http.Request) bool {
	p, _ := r.Context().Value(peerKey{}).(*peer)
	if p == nil {
		return false
	}
	p.once.Do(func() {
		uid, open, found := socketAccount(p.there, p.here)
		p.service = found && (!open || uid != os.Geteuid() && !isPerson(uid))
	})
	return p.service
}

// socketAccount looks up the connected socket of a program on this computer. One that is no longer open belongs to nobody:
// a proxy whose visitor left closes it, while the request still waits to be read.
func socketAccount(from, to netip.AddrPort) (uid int, open, found bool) {
	for range 2 { // Linux can leave out a line while other connections close
		for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
			f, err := os.Open(table)
			if err != nil {
				return 0, false, false
			}
			uid, open, found = findSocket(f, from, to)
			_ = f.Close()
			if found {
				return uid, open, true
			}
		}
	}
	return 0, false, false
}

func findSocket(table io.Reader, from, to netip.AddrPort) (uid int, open, found bool) {
	from4, from6 := procAddr(from)
	to4, to6 := procAddr(to)
	for lines := bufio.NewScanner(table); lines.Scan(); {
		f := strings.Fields(lines.Text()) // sl, local, remote, state, queues, timer, retransmits, uid, timeout, inode
		if len(f) < 10 || (f[1] != from4 || f[2] != to4) && (f[1] != from6 || f[2] != to6) {
			continue
		}
		uid, err := strconv.Atoi(f[7])
		return uid, err == nil && f[9] != "0", true
	}
	return 0, false, false
}

// procAddr writes an address as /proc/net/tcp and /proc/net/tcp6 do. The first is empty for IPv6.
func procAddr(a netip.AddrPort) (v4, v6 string) {
	words := func(b []byte) string {
		var s strings.Builder
		for ; len(b) >= 4; b = b[4:] {
			fmt.Fprintf(&s, "%08X", binary.NativeEndian.Uint32(b))
		}
		return fmt.Sprintf("%s:%04X", s.String(), a.Port())
	}
	addr := a.Addr().Unmap()
	if addr.Is4() {
		b := addr.As4()
		v4 = words(b[:])
	}
	b := addr.As16()
	return v4, words(b[:])
}

func isPerson(uid int) bool {
	accounts, _ := os.ReadFile("/etc/passwd")
	return isPersonIn(string(accounts), uid)
}

// isPersonIn reports whether somebody works with the account uid, as root too. The accounts of services have a number below
// 1000, or one of those that systemd and containers hand out, or no shell. Some systems count their users from 500.
func isPersonIn(passwd string, uid int) bool {
	if uid == 0 {
		return true
	}
	for line := range strings.Lines(passwd) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 7 || f[2] != strconv.Itoa(uid) {
			continue
		}
		shell := path.Base(f[6])
		return shell != "nologin" && shell != "false" && (uid >= 1000 || strings.HasPrefix(f[5], "/home/"))
	}
	return uid >= 1000 && (uid < 61184 || uid > 65534)
}
