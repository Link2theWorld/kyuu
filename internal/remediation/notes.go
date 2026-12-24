package remediation

import (
	"maps"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// notes holds the sentences of plans by code. internal/dashboard/assets/notes.js translates them.
var notes = map[string]string{
	"no_access":         "The commands depend on the host. Add it with kyuu init, then run kyuu audit.",
	"need_systemd":      "The commands need systemd, which this host does not run.",
	"ssh_port":          "Administrators log in on port {port}, so it stays open.",
	"need_tunnel":       "Connect this host to Tailscale or WireGuard, log in over it, then run kyuu audit again. Without a tunnel, closing port {port} locks you out.",
	"login_over_tunnel": "Log in over the tunnel first: {login}",
	"kyuu_over_tunnel":  "kyuu logs in to {old}. Set the host to {new} in kyuu.yaml after the change.",
}

// Notes returns the sentences that plans use, by code.
func Notes() map[string]string { return maps.Clone(notes) }

// note returns the sentence for code. args are pairs of a name and a value: {name} in the sentence becomes the value.
func note(code string, args ...string) core.PlanNote {
	n := core.PlanNote{Code: code, Text: notes[code]}
	for i := 0; i+1 < len(args); i += 2 {
		if n.Args == nil {
			n.Args = map[string]string{}
		}
		n.Args[args[i]] = args[i+1]
		n.Text = strings.ReplaceAll(n.Text, "{"+args[i]+"}", args[i+1])
	}
	return n
}
