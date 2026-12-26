package core

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// OutboundBlock is an address that the fix for a suspicious connection makes a host refuse, or one port of it. The name of
// its table in the packet filter tells a later audit what is refused.
type OutboundBlock struct {
	Addr  netip.Addr
	Port  int // 0 for every port
	Proto string
}

const outboundTable = "kyuu_block_"

// Table is the name of the table in the packet filter.
func (b OutboundBlock) Table() string {
	name := outboundTable + strings.NewReplacer(".", "_", ":", "_").Replace(b.Addr.String())
	if b.Port != 0 {
		name += fmt.Sprintf("_%d_%s", b.Port, b.Proto)
	}
	return name
}

var outboundPort = regexp.MustCompile(`_(\d{1,5})_(tcp|udp)$`)

// ParseOutboundBlock reads the name of a table.
func ParseOutboundBlock(table string) (OutboundBlock, bool) {
	name, ours := strings.CutPrefix(table, outboundTable)
	if !ours {
		return OutboundBlock{}, false
	}
	var b OutboundBlock
	if m := outboundPort.FindStringSubmatch(name); m != nil {
		b.Port, _ = strconv.Atoi(m[1])
		b.Proto = m[2]
		name = strings.TrimSuffix(name, m[0])
	}
	for _, sep := range []string{".", ":"} {
		if a, err := netip.ParseAddr(strings.ReplaceAll(name, "_", sep)); err == nil {
			b.Addr = a
			return b, true
		}
	}
	return OutboundBlock{}, false
}

// Covers reports whether the block refuses connections to a port of an address.
func (b OutboundBlock) Covers(addr string, port int, proto string) bool {
	a, err := netip.ParseAddr(addr)
	return err == nil && a.Unmap() == b.Addr && (b.Port == 0 || b.Port == port && (b.Proto == "udp") == (proto == "udp"))
}
