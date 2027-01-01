//go:build fixlab

package fixlab

import (
	"cmp"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// setup is one way to run into the problem that a fix is for.
type setup struct {
	template string
	name     string
	about    string // for the table: "Redis package, ufw"
	// skip says why the setup does not exist on a system, by system ID or by its family: "apt", "dnf". A system with an
	// empty reason has it, unlike the others of its family.
	skip    map[string]string
	private bool // the host has a second interface in a private network
	cloud   bool // the host has only a private address, to which its provider translates the public one

	// base changes the system before kyuu is connected to it, and make sets up the problem afterwards.
	base func(h *host)
	make func(h *host)
	// unread names parts of the server that the first audit must list as not read, in place of the finding. reads does
	// what they ask for.
	unread []string
	reads  func(h *host)
	// The finding that kyuu must report, by the start of its rule and by a part of the asset ID.
	rule  string
	asset string
	// variant is the way the plan must fix the host, or the end of it. withheld is the code of the note that it must give in place of
	// commands, and resolve does what the note asks for, after which the plan has to have them, or the problem is
	// gone when settles is set.
	variant  string
	withheld string
	resolve  func(h *host, n core.PlanNote)
	// steps does what the notes say in place of commands. It ends the problem.
	steps   func(h *host, plan core.RemediationPlan)
	settles bool

	// closes names the machines that lose a port, and the port: "stranger 22". Whatever else could be reached
	// before the fix can be reached after it, and nothing more.
	closes []string
	// attack does what the problem lets a stranger do. It fails once the problem is gone.
	attack func(h *host) error
	// works does what the service is there for.
	works func(h *host) error
	// before does what the notes of the plan ask for before the commands.
	before func(h *host, plan core.RemediationPlan)
	// after does what the notes ask for once the commands have run, and undone what they ask for after the undo.
	after  func(h *host, plan core.RemediationPlan)
	undone func(h *host, plan core.RemediationPlan)
	// leaves lists what the undo does not bring back, as patterns of snapshot lines.
	leaves []string
	// patient waits until the timer of the automatic undo runs out, in place of starting the undo by hand.
	patient bool
	// drops marks commands that cut off the login in which they are typed. The administrator logs in again.
	drops bool
	// ends marks a problem that runs, and that after ends for good. The undo comes before that.
	ends bool
}

var setups []setup

func TestMain(m *testing.M) {
	code := m.Run()
	theLab.close()
	os.Exit(code)
}

func TestFixes(t *testing.T) {
	seen, picked := map[string]bool{}, false
	for _, s := range setups {
		for _, sys := range Systems {
			name := s.template + "/" + s.name + "/" + sys.ID
			if seen[name] {
				t.Fatalf("two setups are called %s", name)
			}
			seen[name] = true
			t.Run(name, func(t *testing.T) {
				picked = true
				r := &run{T: t, setup: s, result: Result{Template: s.template, Setup: s.name, About: s.about, System: sys.ID}}
				defer r.finish()
				why, ok := s.skip[sys.ID]
				if !ok {
					why = s.skip[sys.family()]
				}
				if why != "" {
					r.result.Status, r.result.Detail = NotApplicable, why
					t.Skip(why)
				}
				l := openLab(t)
				t.Parallel()
				_, r.release = lockOneOf("target", targetsAtOnce())
				t.Cleanup(func() { r.release() })
				r.try(l, sys)
			})
		}
	}
	if !picked {
		t.Fatal("-run matches no setup")
	}
}

// Each setup has a result on each system. It needs no lab.
func TestEverySetupWasTried(t *testing.T) {
	results := published(t)
	var known []string
	check := func(test string, s setup, systems []System) {
		known = append(known, s.template+"/"+s.name)
		var missing []string
		for _, sys := range systems {
			if !slices.ContainsFunc(results, func(r Result) bool { return r.Template == s.template && r.Setup == s.name && r.System == sys.ID }) {
				missing = append(missing, sys.ID)
			}
		}
		if len(missing) > 0 {
			t.Errorf("no result:\n  go test -tags fixlab -timeout 0 ./internal/fixlab -run '%s/%s/%s/(%s)'", test, s.template, s.name, strings.Join(missing, "|"))
		}
	}
	for _, s := range setups {
		check("TestFixes", s, Systems)
	}
	for _, s := range clusterSetups {
		check("TestClusterFixes", s.setup, Clusters)
	}
	for _, s := range cloudSetups {
		check("TestCloudFixes", s.setup, standIns(s.on))
	}
	for _, r := range results {
		if !slices.Contains(known, r.Template+"/"+r.Setup) {
			t.Errorf("the results have a setup that the lab does not know: %s %s", r.Template, r.Setup)
		}
	}
}

// run tries one setup on one system.
type run struct {
	*testing.T
	setup
	h       *host
	open    map[string]string // see host.reach
	step    string
	start   time.Time
	result  Result
	release func() // gives the place of the server back
}

func (r *run) at(step string) {
	if r.start.IsZero() {
		r.start = time.Now()
	}
	r.step = step
	r.Logf("· %3.0fs %s", time.Since(r.start).Seconds(), step)
}

func (r *run) fatalf(format string, args ...any) {
	r.Helper()
	r.result.Detail = fmt.Sprintf(format, args...)
	r.Fatalf("%s: %s", r.step, r.result.Detail)
}

func (r *run) finish() {
	if r.result.Status == "" {
		r.result.Status = Pass
		if r.Failed() {
			r.result.Status, r.result.Step = Fail, r.step
		}
	}
	defer lock("results")()
	if err := r.result.save(resultsDir()); err != nil {
		r.Error(err)
	}
}

func (r *run) try(l *lab, sys System) {
	r.at("set up")
	r.h = l.startHost(r.T, sys, r.setup)
	if r.make != nil {
		r.make(r.h)
	}
	r.result.Program = r.h.real
	r.open = r.h.reach()
	r.expect(true)

	if len(r.unread) > 0 {
		r.at("find out what was not read")
		if found := r.h.audit(); slices.ContainsFunc(found, r.isOurs) {
			r.fatalf("the problem is reported before %q can be read", r.unread)
		}
		r.lists(true)
		r.reads(r.h)
	}
	r.at("find the problem")
	first, ours := r.find()
	r.lists(false)
	plan := ours.Remediation
	if r.withheld != "" && !(oldVersion() && len(plan.Commands) > 0) {
		i := slices.IndexFunc(plan.Before, func(n core.PlanNote) bool { return n.Code == r.withheld })
		if i < 0 || len(plan.Commands) > 0 {
			r.fatalf("want no commands and the note %s, got %+v", r.withheld, plan)
		}
		r.result.Withheld = r.withheld
		if r.resolve == nil {
			r.result.Detail = plan.Before[i].Text
			if r.steps != nil {
				r.result.Variant = byHand
				r.at("do what the notes say")
				r.steps(r.h, plan)
				r.expect(false)
				r.sameReach(r.closes)
				r.gone(first)
				r.at("restart the host")
				r.restart()
				r.expect(false)
			}
			return
		}
		r.at("do what the note says")
		r.resolve(r.h, plan.Before[i])
		if r.settles {
			r.result.Detail = plan.Before[i].Text
			r.expect(false)
			r.gone(first)
			return
		}
		first, ours = r.find()
		plan = ours.Remediation
	}
	r.result.Variant, r.result.Commands, r.result.Confirm, r.result.Undo = plan.Variant, plan.Commands, plan.Confirm, plan.Undo
	if len(plan.Commands) == 0 || !strings.HasSuffix(plan.Variant, r.variant) && !oldVersion() {
		r.fatalf("want commands of the variant %q, got %+v", r.variant, plan)
	}
	r.result.writtenFor(ours, r.h.facts())
	if again := r.result.plan(); !slices.Equal(again.Commands, plan.Commands) && !oldVersion() {
		r.fatalf("the results do not hold what the commands depend on. They would be\n%s", strings.Join(again.Commands, "\n"))
	}
	r.Logf("commands:\n%s", strings.Join(append(slices.Clone(plan.Commands), plan.Confirm...), "\n"))

	if r.setup.before != nil {
		r.at("prepare")
		r.setup.before(r.h, plan)
	}
	start := r.h.snapshot()

	r.at("run the commands")
	r.typeAll(plan.Commands)
	r.typeAll(plan.Confirm)
	if r.ends {
		r.expect(false)
		r.at("undo")
		r.typeAll(plan.Undo)
		r.restored(start)
		r.at("run the commands again")
		r.typeAll(plan.Commands)
	}
	if r.setup.after != nil {
		if r.works != nil {
			r.h.wait("the service to start", patience(time.Minute), func() error { return r.works(r.h) })
		}
		r.sameReach(r.closes) // by the commands alone
		r.setup.after(r.h, plan)
	}
	r.expect(false)
	r.sameReach(r.closes)
	r.gone(first)

	r.at("restart the host")
	r.restart()
	r.expect(false)
	r.sameReach(r.closes)

	r.at("run the commands again")
	for _, c := range append(slices.Clone(plan.Commands), plan.Confirm...) {
		r.h.terminal().typeCommand(c)
	}
	r.expect(false)

	if len(plan.Undo) > 0 {
		r.at("undo")
		r.typeAll(plan.Undo)
		if r.undone != nil {
			r.undone(r.h, plan)
		}
		if r.ends {
			r.expect(false)
			r.unchanged(start)
		} else {
			r.restored(start)
		}
	}
	if len(plan.Confirm) > 0 {
		r.at("wait without confirming")
		start = r.h.snapshot()
		r.typeAll(plan.Commands)
		r.timeUp(plan)
		r.restored(start)

		r.at("restart without confirming")
		r.typeAll(plan.Commands)
		r.restart()
		r.h.wait("the undo", time.Minute, func() error { _, err := r.h.tryRoot("! ls /etc/systemd/system/kyuu-undo-*"); return err })
		r.restored(start)
	}
}

// gone checks that the next audit reports neither the problem nor a new one.
func (r *run) gone(first []core.Finding) {
	r.Helper()
	r.at("audit again")
	second := r.h.audit()
	if j := slices.IndexFunc(second, r.isOurs); j >= 0 {
		r.fatalf("the problem is still reported: %+v", second[j])
	}
	for _, f := range second {
		if !slices.ContainsFunc(first, func(g core.Finding) bool { return g.RuleID == f.RuleID && g.Asset.ID == f.Asset.ID }) {
			r.fatalf("a new problem is reported: %s", list([]core.Finding{f}))
		}
	}
}

// restart restarts the host and waits until it does its work again.
func (r *run) restart() {
	r.Helper()
	r.h.restart()
	r.h.wait("the administrator to log in after the restart", time.Minute, r.h.canLogin)
	if r.works != nil {
		r.h.wait("the service after the restart", time.Minute, func() error { return r.works(r.h) })
	}
}

// timeUp makes the clock of the automatic undo run out.
func (r *run) timeUp(plan core.RemediationPlan) {
	r.Helper()
	timer, _, _ := strings.Cut(strings.TrimPrefix(plan.Confirm[0], "sudo systemctl stop "), " ")
	left := r.h.root("systemctl show --value -p NextElapseUSecMonotonic " + timer + "; cut -d' ' -f1 /proc/uptime")
	r.Logf("%s runs at %s", timer, strings.Join(strings.Fields(left), " "))
	if r.patient {
		r.release() // the server does nothing now, so another one may run
		r.h.wait("the timer", (core.UndoAfterMinutes+2)*time.Minute, func() error { _, err := r.h.tryRoot("! ls /etc/systemd/system/kyuu-undo-*"); return err })
		_, r.release = lockOneOf("target", targetsAtOnce())
		return
	}
	r.h.root(fmt.Sprintf("systemctl daemon-reload; systemctl start %s.service; systemctl stop %s", strings.TrimSuffix(timer, ".timer"), timer))
	if r.drops {
		r.h.rejoin()
		r.h.wait("the administrator to log in again", time.Minute, r.h.canLogin)
	}
}

func (r *run) restored(start []string) {
	r.Helper()
	r.expect(true)
	r.unchanged(start)
}

func (r *run) unchanged(start []string) {
	r.Helper()
	r.sameReach(nil)
	if diff := changes(start, r.h.snapshot(), r.leaves); len(diff) > 0 {
		r.fatalf("the undo leaves:\n%s", strings.Join(diff, "\n"))
	}
}

// typeAll types commands one by one. Each must succeed and leave the administrator a way in.
func (r *run) typeAll(commands []string) {
	r.Helper()
	for _, c := range commands {
		t := r.h.terminal()
		t.mayClose = r.drops
		out, status := t.typeCommand(c)
		if status == "" {
			r.h.hangUp()
			r.h.wait("the administrator to log in again", time.Minute, r.h.canLogin)
			r.h.wait("the commands to end", time.Minute, func() error { _, err := r.h.tryRoot("! pgrep -f 'up -d'"); return err })
			continue
		}
		if status != "0" {
			r.fatalf("exit status %s of\n%s\n%s", status, c, out)
		}
		if err := r.h.canLogin(); err != nil {
			r.fatalf("the administrator is locked out after\n%s\n%v", c, err)
		}
	}
}

// expect checks that the service works, that the administrator can log in, and that the problem is there or gone.
func (r *run) expect(problem bool) {
	r.Helper()
	if err := r.h.canLogin(); err != nil {
		r.fatalf("the administrator is locked out: %v", err)
	}
	if r.works != nil {
		if err := r.works(r.h); err != nil {
			r.fatalf("the service does not work: %v", err)
		}
	}
	if r.attack == nil {
		return
	}
	err := r.attack(r.h)
	for until := time.Now().Add(30 * time.Second); (err == nil) != problem && time.Now().Before(until); err = r.attack(r.h) {
		time.Sleep(time.Second) // a service has just started, or is still taking up its settings
	}
	if problem && err != nil {
		r.fatalf("a stranger cannot do it: %v", err)
	}
	if !problem && err == nil {
		r.fatalf("a stranger can still do it")
	}
}

// lists checks that the last audit names the parts in unread as not read, or that it read them.
func (r *run) lists(missing bool) {
	r.Helper()
	parts := core.UnreadParts(r.h.facts())
	for _, name := range r.unread {
		if slices.ContainsFunc(parts, func(p core.UnreadPart) bool { return strings.HasPrefix(p.Part, name+": ") }) != missing {
			r.fatalf("the audit lists as not read: %+v", parts)
		}
	}
}

// find lets kyuu audit report the problem, and returns all it reports, and this one.
func (r *run) find() ([]core.Finding, core.Finding) {
	r.Helper()
	found := r.h.audit()
	i := slices.IndexFunc(found, r.isOurs)
	if i < 0 {
		r.fatalf("kyuu audit does not report %s on %q:\n%s", r.rule, r.asset, list(found))
	}
	if id := found[i].Remediation.TemplateID; id != r.template && !oldVersion() {
		r.fatalf("the plan comes from %s", id)
	}
	return found, found[i]
}

// sameReach checks that nobody reaches the ports named in closed, and that everybody can reach what they could before.
func (r *run) sameReach(closed []string) {
	r.Helper()
	now := r.h.reach()
	var diff []string
	for key, before := range r.open {
		want := before
		if slices.Contains(closed, key) {
			want = "closed"
		}
		if now[key] != want {
			diff = append(diff, fmt.Sprintf("%s: %s, was %s", key, cmp.Or(now[key], "not listening"), before))
		}
	}
	for key, state := range now {
		if _, known := r.open[key]; !known {
			diff = append(diff, fmt.Sprintf("%s: %s, was not listening", key, state))
		}
	}
	if slices.Sort(diff); len(diff) > 0 {
		r.fatalf("other ports than %q changed:\n%s", closed, strings.Join(diff, "\n"))
	}
}

// oldVersion reports whether the lab tries another version of kyuu, which knows other fixes. It gives commands where
// this one says why it has none, and the lab types them all the same.
func oldVersion() bool { return os.Getenv("FIXLAB_KYUU") != "" }

func (r *run) isOurs(f core.Finding) bool {
	return strings.HasPrefix(f.RuleID, r.rule) && strings.Contains(f.Asset.ID, r.asset)
}

func list(findings []core.Finding) string {
	lines := []string{"nothing"}
	for i, f := range findings {
		if i == 0 {
			lines = nil
		}
		lines = append(lines, fmt.Sprintf("%s %s %s: %s", f.Severity, f.RuleID, f.Asset.ID, f.Title))
	}
	return strings.Join(lines, "\n")
}

func init() {
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		panic("the images exist for amd64 and arm64")
	}
}
