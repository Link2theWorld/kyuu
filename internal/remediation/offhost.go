package remediation

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Elsewhere is a template for what is no host of its own: a cloud account, an organization, a cluster, a domain. The
// finding holds all that the plan needs.
type Elsewhere struct {
	Name string
	// On names the system that the plan is for, as internal/fixlab calls it.
	On    func(f core.Finding) string
	Write func(f core.Finding) core.RemediationPlan
}

func (t Elsewhere) ID() string { return t.Name }

func (t Elsewhere) Render(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	plan := t.Write(f)
	plan.TemplateID = t.Name
	if len(plan.Commands) == 0 {
		return plan, nil
	}
	system := t.On(f)
	switch on := tested()[t.Name][plan.Variant]; {
	case slices.Contains(on, system):
		plan.Tried = []core.PlanNote{note("tried", "systems", strings.Join(on, ", "))}
	case slices.Contains(on, StandIn(system)):
		plan.Tried = []core.PlanNote{note("tried_stand_in", "system", system)}
	default:
		plan.Tried = []core.PlanNote{note("not_tried", "system", system)}
	}
	return plan, nil
}

// StandIn is the name under which the results hold a run of the real program against a copy of the service it talks to.
func StandIn(system string) string { return system + " (stand-in)" }

// Note returns a sentence of notes.go for a plan that another package writes.
func Note(code string, args ...string) core.PlanNote { return note(code, args...) }

var plainWord = regexp.MustCompile(`^[A-Za-z0-9@%+=:,./_-]+$`)

// Quote returns s as one word for a POSIX shell.
func Quote(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return shellQuote(s)
}

// Chain joins commands into one, which stops at the first that fails.
func Chain(commands ...string) string { return strings.Join(commands, " &&\n  ") }

// TunnelLogin returns the command that logs in to sshd on a port over a private network of the host, and the address
// of the host there.
func (h *Host) TunnelLogin(port int) (command, address string, ok bool) {
	_, addr, ok := h.loginTunnel(port)
	if !ok {
		return "", "", false
	}
	return sshCommand(port, addr.String()), addr.String(), true
}

// OverSSH returns the command that brings a port of the host to the computer it is typed on, and its address there.
func (h *Host) OverSSH(port int) (command, address string) {
	options, address := forward([]int{port}, h.answersAt)
	return h.sshCommand(options...), address
}

// Strangers returns the public addresses that use a TCP port now.
func (h *Host) Strangers(port int) []string {
	return h.cutOff([]hostPort{{"tcp", port}}, keepOpen{})
}

// PortList names ports for a sentence.
func PortList(ports []int) string {
	names := make([]string, len(ports))
	for i, p := range ports {
		names[i] = strconv.Itoa(p)
	}
	return strings.Join(names, ", ")
}
