package egress

import (
	"path"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// relayPrograms connect to whatever address their users or other machines give them: proxies, and programs that share
// files or blocks with each other.
var relayPrograms = programSet("3proxy brook caddy-naive clash clash-meta danted glider gost hysteria juicity-server microsocks mihomo naive " +
	"privoxy shadowsocks-server sing-box snell-server sockd squid ss-local ss-server sslocal ssserver tinyproxy tor trojan trojan-go " +
	"tuic-server v2ray xray bitcoind btcd deluged geth ipfs lnd qbittorrent qbittorrent-nox syncthing transmission-daemon")

var ircPrograms = programSet("ergo hexchat inspircd irssi limnoria matterbridge ngircd solanum supybot unrealircd weechat weechat-headless znc")

// portUsers are ordinary programs for ports that backdoors and miners use as well.
var portUsers = map[int]map[string]bool{
	6666: ircPrograms, 6667: ircPrograms, 6697: ircPrograms,
	8333: programSet("bitcoind btcd electrs lnd"),
	9001: programSet("tor"), 9050: programSet("tor"),
}

// programSet also holds the first 15 letters of long names, which are all that Linux shows.
func programSet(names string) map[string]bool {
	set := map[string]bool{}
	for _, n := range strings.Fields(names) {
		set[n], set[n[:min(len(n), 15)]] = true, true
	}
	return set
}

// IsRelay reports whether a program connects where others want, so that its destinations say nothing about the host. A
// program with such a name that takes no connections serves nobody.
func IsRelay(program string, listens bool) bool {
	return listens && relayPrograms[ToolProgramName(program)]
}

// UsesPort reports whether a program is one that the port of a destination is there for.
func UsesPort(program string, port int) bool { return portUsers[port][ToolProgramName(program)] }

// relayTest returns IsRelay for the connections in the facts of an audit.
func relayTest(eval core.EvalContext) func(DestinationRecord) bool {
	type key struct{ target, name string }
	listening, containers := map[key]bool{}, map[key]bool{}
	for _, f := range eval.FactsOfKind(collectors.FactHostSocket) {
		listening[key{f.TargetID, ToolProgramName(strVal(f.Data["process"]))}] = true
	}
	for _, f := range eval.FactsOfKind(collectors.FactContainerRuntime) {
		image := path.Base(core.ImageRepository(strVal(f.Data["image"])))
		containers[key{f.TargetID, strVal(f.Data["name"])}] = relayPrograms[image] || image == "v2fly-core" || image == "tor-proxy"
	}
	return func(rec DestinationRecord) bool {
		return IsRelay(rec.Process, listening[key{rec.TargetID, ToolProgramName(rec.Process)}]) ||
			rec.Container != "" && containers[key{rec.TargetID, rec.Container}]
	}
}
