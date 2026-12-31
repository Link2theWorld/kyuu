package dashboard

import (
	"encoding/binary"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// A proxy that adds no header is known by its account only. The owner, whose browser or tunnel looks the same, must not be
// taken for one.
func TestServicesAreNotTheOwner(t *testing.T) {
	const passwd = `root:x:0:0:root:/root:/bin/bash
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
nginx:x:997:992:Nginx web server:/var/lib/nginx:/sbin/nologin
postgres:x:105:110::/var/lib/postgresql:/bin/bash
lima:x:501:1000::/home/lima.linux:/bin/bash
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
www:x:1001:1001::/home/www:/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
`
	for uid, want := range map[int]bool{
		0: true, 501: true, 1000: true, 1500: true, 200000: true, // 1500 and 200000 are in no file, as in a container or with LDAP
		33: false, 101: false, 105: false, 997: false, 1001: false, 61500: false, 65532: false, 65534: false,
	} {
		if person, shell := accountIn(passwd, uid); (person && shell) != want {
			t.Errorf("account %d: want person %t", uid, want)
		}
	}

	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the tables below are of a little-endian computer")
	}
	const header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	const table = header +
		"   0: 0100007F:2253 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11 1 0 100 0 0 10 0\n" +
		"   1: 0100007F:2253 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 12 1 0 20 4 30 10 -1\n" +
		"   2: 0100007F:D431 0100007F:2253 01 00000000:00000000 00:00000000 00000000    33        0 13 1 0 20 4 30 10 -1\n" +
		"   3: 0100007F:D432 0100007F:2253 06 00000000:00000000 03:00000F9A 00000000     0        0 0 3 0\n" +
		"   4: 0100007F:D435 0100007F:2253 02 00000000:00000000 01:00000064 00000000     0        0 16 2 0 20 4 30 10 -1\n"
	const table6 = header +
		"   0: 0000000000000000FFFF00000100007F:D433 0000000000000000FFFF00000100007F:2253 01 00000000:00000000 00:00000000 00000000   997        0 14 1 0 20 4 30 10 -1\n" +
		"   1: 00000000000000000000000001000000:D434 00000000000000000000000001000000:2253 01 00000000:00000000 00:00000000 00000000  1000        0 15 1 0 20 4 30 10 -1\n"
	for _, tc := range []struct {
		table, from, to string
		uid             int
		open, found     bool
	}{
		{table, "127.0.0.1:54321", "127.0.0.1:8787", 33, true, true},
		{table, "127.0.0.1:54322", "127.0.0.1:8787", 0, false, true}, // closed, no longer of root
		{table, "127.0.0.1:54325", "127.0.0.1:8787", 0, false, true}, // root has the port again, and is not let in yet
		{table, "127.0.0.1:54399", "127.0.0.1:8787", 0, false, false},
		{table6, "127.0.0.1:54323", "127.0.0.1:8787", 997, true, true}, // a program with an IPv6 socket
		{table6, "[::1]:54324", "[::1]:8787", 1000, true, true},
	} {
		uid, open, found := findSocket(strings.NewReader(tc.table), netip.MustParseAddrPort(tc.from), netip.MustParseAddrPort(tc.to))
		if uid != tc.uid || open != tc.open || found != tc.found {
			t.Errorf("%s: account %d, open %t, found %t", tc.from, uid, open, found)
		}
	}

	forgotten(t)

	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr, r.Host = "127.0.0.1:54321", "localhost:8787"
	if !OnThisComputer(r) {
		t.Error("where nobody knows the account, a browser of this computer has to get in")
	}
}

// forgotten checks who counts as the owner once Linux no longer lists the other end of a connection.
func forgotten(t *testing.T) {
	if _, err := os.Stat("/proc/net/tcp"); err != nil {
		return
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for reset, service := range map[bool]bool{false: false, true: true} {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if reset {
			_ = c.(*net.TCPConn).SetLinger(0)
			_ = c.Close()
		}
		r := httptest.NewRequest("POST", "/", nil)
		if got := fromService(r.WithContext(ConnContext(t.Context(), conn))); got != service {
			t.Errorf("reset %t: from a service %t", reset, got)
		}
	}
	// Linux never lists a program of Windows that calls WSL.
	outside := netip.MustParseAddrPort("127.0.0.1:1")
	for state, service := range map[uint8]bool{tcpUnknown: false, tcpEstablished: false, tcpClosed: true, 8: true} {
		_, open, found := socketAccount(outside, outside, func() uint8 { return state })
		if open || found != service {
			t.Errorf("state %d: open %t, found %t", state, open, found)
		}
	}
}
