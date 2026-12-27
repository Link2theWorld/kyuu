package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// AttackReport is what one answer did about an attack.
type AttackReport struct {
	core.AttackAnswer
	Done []core.EnforcementRecord `json:"done"`
	Left []core.EnforcementRecord `json:"left"`
}

// RunEnforceAnswer decides about all requests of an attack at once, and about the sources that do the same later.
func RunEnforceAnswer(ctx context.Context, g GlobalOptions, id string, block bool, opts EnforceOptions) (*AttackReport, error) {
	open := openForRecord
	if block {
		open = func(g GlobalOptions, opts EnforceOptions) (*enforcementRuntime, error) {
			return openEnforcement(g, opts, true)
		}
	}
	rt, err := open(g, opts)
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	a, finish, err := rt.enforcer.AnswerAttack(ctx, id, block, opts.actor(), "cli")
	if err != nil {
		return nil, err
	}
	out := finish(ctx)
	rep := &AttackReport{AttackAnswer: a, Done: append([]core.EnforcementRecord{}, out.Done...), Left: append([]core.EnforcementRecord{}, out.Left...)}
	if opts.JSON {
		err = writeIndentedJSON(g.stdout(), rep)
	} else {
		_, err = fmt.Fprint(g.stdout(), renderAttackAnswer(a, out))
	}
	if out.Err != nil {
		err = errors.Join(err, errors.New("app: not everything was done, see kyuu enforce list --pending"))
	}
	return rep, err
}

// attackResult says in a few words what came of an answer.
func attackResult(a core.AttackAnswer, out containment.AttackOutcome) string {
	verb := "denied"
	if a.Block {
		verb = "blocked"
	}
	s := fmt.Sprintf("%d %s", len(core.SubjectsOf(out.Done)), verb)
	if n := len(core.SubjectsOf(out.Left)); n > 0 {
		s += fmt.Sprintf(", %d still waiting", n)
	}
	return s
}

func renderAttackAnswer(a core.AttackAnswer, out containment.AttackOutcome) string {
	verb := "Denied"
	if a.Block {
		verb = "Approved"
	}
	var b strings.Builder
	fmt.Fprintf(&b, " %s %s · %s\n", verb, a.ID, attackResult(a, out))
	if len(out.Done) > 0 {
		fmt.Fprintf(&b, "   %s\n", namesOf(core.SubjectsOf(out.Done)))
	}
	left := make(map[string][]core.EnforcementRecord) // by what keeps them
	for _, r := range out.Left {
		why := firstNonEmpty(core.SanitizeUntrustedText(r.Error, 160), core.AskReason(r.Reason).String(), "not done")
		left[why] = append(left[why], r)
	}
	help := ""
	for _, why := range slices.Sorted(maps.Keys(left)) {
		fmt.Fprintf(&b, " Still waiting · %s · %s\n", namesOf(core.SubjectsOf(left[why])), why)
		help = cmp.Or(help, pfHelp(why))
	}
	b.WriteString(help)
	next := "KYUU sends no message about new ones that do the same"
	if a.Block {
		next = "new ones that do the same are blocked too · stop that with kyuu enforce deny " + a.ID
	}
	fmt.Fprintf(&b, " Until %s, %s\n", formatEnforceTime(&a.Until), next)
	return b.String()
}

// namesOf lists the first of the names.
func namesOf(names []string) string {
	const most = 5
	s := make([]string, 0, most)
	for _, n := range names[:min(len(names), most)] {
		s = append(s, core.SanitizeUntrustedText(n, 48))
	}
	if more := len(names) - len(s); more > 0 {
		return strings.Join(s, ", ") + fmt.Sprintf(" and %d more", more)
	}
	return strings.Join(s, ", ")
}

// renderWaitingAttacks lists the attacks from several sources, or from ever more, which one answer decides.
func renderWaitingAttacks(recs []core.EnforcementRecord) string {
	var b strings.Builder
	for _, a := range core.WaitingAttacks(recs) {
		if n := len(core.SubjectsOf(a.Requests)); n > 1 || a.Deed == core.DeedFlood {
			fmt.Fprintf(&b, " %s · %d on %s %s · kyuu enforce approve %s\n", a.ID, n, firstNonEmpty(a.Server, "edge"), a.Deed, a.ID)
			if slices.ContainsFunc(a.Requests, core.EnforcementRecord.UnsureServer) {
				fmt.Fprintf(&b, "   %s, so check that it is %s\n", core.AskUnsureServer, a.Server)
			}
		}
	}
	return b.String()
}

// renderAnswers lists the attacks whose new sources KYUU blocks because a person said so.
func renderAnswers(answers []core.AttackAnswer) string {
	var b strings.Builder
	for _, a := range answers {
		if a.Block {
			fmt.Fprintf(&b, " Blocks every address that %s on %s until %s · stop with kyuu enforce deny %s\n", a.Deed, firstNonEmpty(a.Server, "edge"), formatEnforceTime(&a.Until), a.ID)
		}
	}
	return b.String()
}
