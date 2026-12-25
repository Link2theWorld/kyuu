package zerotrust

import (
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// OpenPort is a TCP port on which a host answers strangers, as far as the host itself can tell.
type OpenPort struct {
	Port int
	// Program is "" when the audit could not see what holds the port.
	Program string
	Service core.Service // empty when nothing names the program
	// ForOwner is true when strangers have no business there, AsksLogin when the service asks them for a login.
	ForOwner, AsksLogin bool
}

// OpenPorts returns the open ports of the hosts in the facts by target ID.
func OpenPorts(eval core.EvalContext) map[string][]OpenPort {
	open := map[string][]OpenPort{}
	for _, s := range collectClassifiedSockets(eval) {
		if s.proto != "tcp" || !s.reachability.IsPublic() {
			continue
		}
		p := OpenPort{Port: s.port, Service: s.svc, ForOwner: s.forOwner()}
		if s.known || !core.FrontProcess(s.process) {
			p.Program = s.process
		}
		p.AsksLogin, _ = exposure{serviceBehind: s.serviceBehind, sockets: []socketCandidate{s}}.login()
		for _, kind := range []winRemoteKind{winRemoteRDP, winRemoteWinRM, winRemoteSMB} {
			if strings.EqualFold(s.service, kind.service) {
				p.Service = core.Service{Slug: kind.service, Display: kind.display, Kind: core.ServiceControl, Login: core.LoginOn}
				p.ForOwner, p.AsksLogin = true, true
			}
		}
		open[s.targetID] = append(open[s.targetID], p)
	}
	return open
}
