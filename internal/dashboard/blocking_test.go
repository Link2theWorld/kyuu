package dashboard_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// blockingConsole is a KYUU with write channels.
type blockingConsole struct {
	stubConsoleController
	snap    dashboard.DefenseRuntimeSnapshot
	fail    error
	changes []string
}

func (c *blockingConsole) DefenseSnapshot(context.Context) (dashboard.DefenseRuntimeSnapshot, error) {
	return c.snap, nil
}

func (c *blockingConsole) ApproveEnforcement(context.Context, string, string) (core.EnforcementRecord, error) {
	return core.EnforcementRecord{}, c.fail
}

func (c *blockingConsole) RollbackEnforcement(context.Context, string, string, string) (core.EnforcementRecord, error) {
	return core.EnforcementRecord{}, c.fail
}

func (c *blockingConsole) ChangeOwner(_ context.Context, address string, add bool, actor string) error {
	if address == "nonsense" {
		return &dashboard.CodedError{Code: dashboard.CodeNotAddress, Err: errors.New("no address")}
	}
	c.changes = append(c.changes, fmt.Sprintf("%s add=%t %s", address, add, actor))
	return nil
}

func homeOf(t *testing.T, srv http.Handler) dashboard.HomeResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	var home dashboard.HomeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &home); err != nil {
		t.Fatalf("%d %s: %v", rec.Code, rec.Body, err)
	}
	return home
}

// A block stays on the page for as long as it is in effect, no matter how much happens afterwards.
func TestHomeListsEveryOpenAction(t *testing.T) {
	var actions []core.EnforcementRecord
	add := func(n int, status core.EnforcementStatus) {
		for range n {
			actions = append(actions, core.EnforcementRecord{Kind: "block_source", TargetID: "host-01", Subject: "198.51.100.77", Status: status})
		}
	}
	add(120, core.EnforcementExpired) // the newest
	add(3, core.EnforcementApplying)
	add(130, core.EnforcementActive)
	add(105, core.EnforcementPending)
	srv, _ := newConsoleServer(t, nil, &blockingConsole{}, actions...)
	home := homeOf(t, srv)

	listed := map[string]int{}
	seen := map[string]bool{}
	for i, a := range home.Actions {
		listed[a.Status]++
		if seen[a.ID] || i > 0 && a.CreatedAt > home.Actions[i-1].CreatedAt {
			t.Fatalf("action %d of %d is there twice or out of order: %s", i, len(home.Actions), a.ID)
		}
		seen[a.ID] = true
	}
	if home.Blocking.Active != 133 || home.Blocking.Waiting != 105 {
		t.Errorf("active %d, waiting %d", home.Blocking.Active, home.Blocking.Waiting)
	}
	if listed["applying"] != 3 || listed["active"] != 97 || listed["pending"] != 100 || listed["expired"] != 100 {
		t.Errorf("listed %v", listed)
	}
}

func TestHomeComparesTheServersWithTheRecords(t *testing.T) {
	now, before := fixedNow, fixedNow.Add(-time.Hour)
	srv, _ := newConsoleServer(t, nil, &blockingConsole{snap: dashboard.DefenseRuntimeSnapshot{
		Auto: 12, AutoWrong: 1,
		Checks: []core.ServerCheck{
			{Server: "web-1", Tried: now, At: now.Add(800 * time.Millisecond), Ledger: 7, Rules: 7}, // when the answer came
			{Server: "web-2", Tried: now, At: before, Ledger: 5, Rules: 4, Differ: 1, Error: "kyuu-enforce on web-2: dial tcp 192.0.2.9:22: i/o timeout"},
			{Server: "web-3", Tried: now, Error: "kyuu-enforce on web-3 refused apply: the script on the server is of an earlier KYUU, kyuu-target-init.sh --enforce installs the current one"},
			{Server: "web-4", Tried: now, At: now, Ledger: 1, Differ: 1, Error: "nft refused the rules", LoginsError: "the journal of sshd could not be read"},
			{Server: "web-5"},
		},
		Owners: []core.Owner{
			{Address: "203.0.113.5", How: core.OwnerByKey, Server: "web-1", Account: "ops", LastSeen: before},
			{Address: "203.0.113.6", How: core.OwnerByConsole, LastSeen: now, Removed: true},
		},
	}})
	got := homeOf(t, srv).Blocking
	at, earlier := now.Format(time.RFC3339), before.Format(time.RFC3339)
	want := []dashboard.HomeRules{
		{ID: "web-1", At: at, Tried: at, Read: true, Ledger: 7, Rules: 7},
		{ID: "web-2", At: earlier, Tried: at, Ledger: 5, Rules: 4, Differ: 1, Why: "unreachable"},
		{ID: "web-3", Tried: at, Why: dashboard.CodeOldScript},
		{ID: "web-4", At: at, Tried: at, Read: true, Ledger: 1, Differ: 1, Why: "other", Logins: "journal"},
		{ID: "web-5"},
	}
	if !slices.Equal(got.Rules, want) {
		t.Errorf("rules = %+v\nwant    %+v", got.Rules, want)
	}
	if got.Auto != 12 || got.Wrong != 1 || !slices.Equal(got.Owners, []dashboard.HomeOwner{{Address: "203.0.113.5", How: "key", Account: "ops", Server: "web-1", Last: earlier}}) {
		t.Errorf("%+v", got)
	}
}

func TestActionViewSaysWhatIsNotSettled(t *testing.T) {
	until := fixedNow.Add(time.Hour)
	undo := &core.EnforcementUndo{Status: core.EnforcementRolledBack, Why: "manual"}
	block := func(status core.EnforcementStatus, edit func(*core.EnforcementRecord)) core.EnforcementRecord {
		rec := core.EnforcementRecord{Kind: "block_source", TargetID: "host-01", Subject: "198.51.100.77", Status: status, Reason: "decoy_used", Auto: true, ExpiresAt: &until}
		edit(&rec)
		return rec
	}
	srv, _ := newConsoleServer(t, nil, &blockingConsole{},
		block(core.EnforcementActive, func(*core.EnforcementRecord) {}),
		block(core.EnforcementActive, func(r *core.EnforcementRecord) {
			r.Undo, r.Error = undo, "manual: host: kyuu-enforce on host-01: i/o timeout"
		}),
		block(core.EnforcementApplying, func(r *core.EnforcementRecord) {
			r.Trial = &core.EnforcementTrial{NotChecked: []string{"sites"}}
		}),
		block(core.EnforcementApplying, func(r *core.EnforcementRecord) { r.Error = "host: no answer: connection reset by peer" }),
		block(core.EnforcementPending, func(r *core.EnforcementRecord) {
			r.Owner = &core.Owner{Address: "198.51.100.0/24", How: core.OwnerByHand}
		}),
		block(core.EnforcementRolledBack, func(r *core.EnforcementRecord) { r.Ended = core.EndedMistake }),
	)
	actions := homeOf(t, srv).Actions
	if len(actions) != 6 {
		t.Fatalf("%d actions", len(actions))
	}
	for i, want := range []struct{ state, failure, ended string }{
		{},
		{state: dashboard.StateUndoing, failure: "unreachable"},
		{state: dashboard.StateTrial},
		{state: dashboard.StateUnsure, failure: "unreachable"},
		{},
		{ended: "mistake"},
	} {
		if a := actions[i]; a.State != want.state || a.Failure != want.failure || a.Ended != want.ended || a.Reason != "decoy_used" || !a.Auto {
			t.Errorf("action %d = %+v, want %+v", i, a, want)
		}
	}
	if o := actions[4].Owner; o == nil || o.Address != "198.51.100.0/24" || o.How != "hand" {
		t.Errorf("owner = %+v", o)
	}
	if !slices.Equal(actions[2].NotChecked, []string{"sites"}) {
		t.Errorf("not checked = %v", actions[2].NotChecked)
	}
}

// KYUU goes on by itself with an undo and an approval that a server has not confirmed. The answer says so, and an
// action that did not begin stays an error.
func TestAnswerToAnActionThatGoesOn(t *testing.T) {
	open := func(status core.EnforcementStatus, undo *core.EnforcementUndo) core.EnforcementRecord {
		return core.EnforcementRecord{Kind: "block_source", TargetID: "host-01", Subject: "198.51.100.77", Status: status, Undo: undo}
	}
	srv, _ := newConsoleServer(t, nil, &blockingConsole{fail: &dashboard.CodedError{Code: dashboard.CodeUnconfirmed, Err: errors.New("no answer")}},
		open(core.EnforcementActive, &core.EnforcementUndo{Status: core.EnforcementRolledBack, Why: "manual"}),
		open(core.EnforcementApplying, nil),
		open(core.EnforcementActive, nil),
	)
	for _, tc := range []struct {
		id, verb, state string
		want            int
	}{
		{"enf_000000000001", "rollback", dashboard.StateUndoing, http.StatusAccepted},
		{"enf_000000000002", "approve", dashboard.StateUnsure, http.StatusAccepted},
		{"enf_000000000003", "rollback", "", http.StatusBadRequest},
		{"enf_000000000003", "approve", "", http.StatusBadRequest},
		{"enf_000000000009", "rollback", "", http.StatusBadRequest},
	} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, postConsole("/api/v1/enforcement/"+tc.id+"/"+tc.verb, `{}`))
		var view dashboard.EnforcementActionView
		if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
			t.Fatal(err)
		}
		if rec.Code != tc.want || view.State != tc.state {
			t.Errorf("%s %s = %d %s", tc.verb, tc.id, rec.Code, rec.Body)
		}
	}
}

func TestOwnersAreChangedInTheConsole(t *testing.T) {
	console := &blockingConsole{}
	srv, ledger := newConsoleServer(t, nil, console)
	post := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, postConsole("/api/v1/enforcement/owners", body))
		return rec
	}
	for body, want := range map[string]int{
		`{"address":" 198.51.100.9 "}`:            http.StatusOK,
		`{"address":"203.0.113.5","remove":true}`: http.StatusOK,
		`{"address":"nonsense"}`:                  http.StatusBadRequest,
		`{"address":""}`:                          http.StatusBadRequest,
	} {
		rec := post(body)
		if rec.Code != want {
			t.Errorf("%s = %d %s", body, rec.Code, rec.Body)
		}
		if want == http.StatusOK && !strings.Contains(rec.Body.String(), `"blocking":{`) {
			t.Errorf("%s does not answer with the data of the page: %s", body, rec.Body)
		}
	}
	if rec := post(`{"address":"nonsense"}`); !strings.Contains(rec.Body.String(), `"code":"address"`) {
		t.Errorf("no code: %s", rec.Body)
	}
	slices.Sort(console.changes)
	if want := []string{"198.51.100.9 add=true web:loopback", "203.0.113.5 add=false web:loopback"}; !slices.Equal(console.changes, want) {
		t.Errorf("changes = %q", console.changes)
	}
	entries, err := ledger.List()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(entries, func(e security.LedgerEntry) bool {
		return e.Action == "dashboard.enforcement.owners" && e.Target == "203.0.113.5" && e.Details["action"] == "remove"
	}) {
		t.Errorf("the audit ledger does not have the change: %+v", entries)
	}
	foreign := postConsole("/api/v1/enforcement/owners", `{"address":"198.51.100.9"}`)
	foreign.Header.Set("Origin", "http://evil.example")
	rec := httptest.NewRecorder()
	if srv.ServeHTTP(rec, foreign); rec.Code != http.StatusForbidden {
		t.Errorf("another site changed the list: %d", rec.Code)
	}
}

// blockingPage opens the protection page of an interactive console with what blocking says.
const blockingPage = `;
const at = (minutes) => new Date(Date.now() + minutes * 6e4).toISOString();
const block = (id, more) => ({ id, kind: 'block_source', target_id: 'web-1', subject: '198.51.100.7', status: 'active', reason: 'decoy_used', can_rollback: true, ...more });
const same = { ...homes.unread, interactive: true, engines: [], actions: [] };
const blocking = (more) => ({ ...same.blocking, enabled: true, mode: 'auto', limit: 'auto', ...more });
let home = same;
const hash = '#protection';
`

func TestPageComparesTheServersWithTheRecords(t *testing.T) {
	runScript(t, "const homes = "+missedHomes(t)+blockingPage+openPage+showPage+`
const rules = [
  { id: 'web-1', at: at(-2), read: true, ledger: 7, rules: 7, differ: 0, why: '', logins: '' },
  { id: 'web-2', at: at(-1), read: true, ledger: 5, rules: 5, differ: 0, why: '', logins: '' },
];
let text = await show({ ...same, blocking: blocking({ rules, active: 12, auto: 12, wrong: 1 }) }, '#protection/blocked');
assert.ok(text.includes('The rules that were read match the records'), text);
assert.ok(text.includes('Compared 2 minutes ago'), 'the time is not that of the oldest check');
assert.ok(text.includes('12 automatic blocks in 30 days, 1 wrong'));
assert.ok(!text.includes('web-2'), 'a server without a problem is listed');

// The numbers of a server that was not read are not known. They are not added to the others and not called equal.
text = await show({ ...same, blocking: blocking({ rules: [
  rules[0],
  { id: 'web-3', at: at(-300), read: false, ledger: 90, rules: 90, differ: 0, why: 'unreachable', logins: '' },
  { id: 'web-4', at: '', read: false, ledger: 0, rules: 0, differ: 0, why: 'login', logins: '' },
  { id: 'web-5', at: at(-1), read: true, ledger: 1, rules: 0, differ: 1, why: 'other', logins: '' },
  { id: 'web-6', at: at(-1), read: true, ledger: 0, rules: 0, differ: 0, why: '', logins: 'old_script' },
] }) }, '#protection/blocked');
for (const s of ['1 rule not as in the records of KYUU <',
  'web-3', t('w:unreachable') + ' · Last read 5 hours ago', 'web-4', t('w:login') + ' · Not read yet',
  'web-5', '1 rule not as in the records of KYUU · Run kyuu enforce status for the reason', 'web-6', t('oldScript', { host: 'web-6' })]) assert.ok(text.includes(s), 'lacks ' + s + '\n' + text);

text = await show({ ...same, blocking: blocking({ rules: [{ ...rules[0], read: false, at: '', why: 'unreachable' }] }) }, '#protection/blocked');
assert.ok(!text.includes('the records'), 'a comparison without a server that was read');
text = await show({ ...same, blocking: blocking() }, '#protection/blocked');
assert.ok(!text.includes('the records') && !text.includes('automatic blocks'), 'numbers without a server');

// What makes the firewall of a Mac read the rules is on the page until a block works there.
const pf = { pf_setup: ['turn on', 'load'], pf_undo: ['turn off'] };
text = await show({ ...same, blocking: blocking({ ...pf, rules: [{ ...rules[0], read: false, why: 'pf' }] }) }, '#protection/blocked');
for (const s of [t('pfUnread').slice(0, -1), 'turn on\nload', 'turn off']) assert.ok(text.includes(s), 'lacks ' + s + '\n' + text);
const failed = block('a1', { status: 'failed', can_rollback: false, failure: 'pf' });
assert.ok((await show({ ...same, actions: [failed], blocking: blocking(pf) }, '#protection/blocked')).includes('turn on'));
assert.ok(!(await show({ ...same, actions: [block('a2'), failed], blocking: blocking(pf) }, '#protection/blocked')).includes('turn on'));
`)
}

// An attack is one card, which one answer decides, and everything that the engine says about a request has copy.
func TestPageAsksOnceAboutAnAttack(t *testing.T) {
	reasons, err := json.Marshal(core.AskReasons())
	if err != nil {
		t.Fatal(err)
	}
	deeds, err := json.Marshal(core.Deeds())
	if err != nil {
		t.Fatal(err)
	}
	runScript(t, "const homes = "+missedHomes(t)+blockingPage+openPage+showPage+`
const wait = (id, more) => block(id, { status: 'pending', can_rollback: false, can_approve: true, can_deny: true, ...more });
const asks = (attacks, actions) => show({ ...same, actions, blocking: blocking({ attacks, waiting: actions.length }) }, '#protection/waiting');
const many = { id: 'atk_000000000001', host: 'web-1', deed: 'got_in', requests: 2, sources: 2, blocked: '', working: false, failure: '' };
const two = [wait('a1', { attack: many.id, deed: 'got_in', reason: 'approve_only_mode' }), wait('a2', { attack: many.id, deed: 'got_in' }), wait('a3', { reason: 'undone_before' })];
let text = await asks([many], two);
assert.ok(text.includes('Block 2 addresses that attack web-1') && text.includes('Attacked, then signed in') && text.includes('It stays signed in after a block'), text);
assert.equal(text.split('data-verb="approve"').length - 1, 2, 'an attack and a request alone each have one button');
assert.ok(text.includes('data-id="atk_000000000001"') && !text.includes('data-id="a1"'));
text = await asks([{ ...many, working: true }], two.slice(0, 2));
assert.ok(text.includes('Blocking them now') && !text.includes('data-verb'), text);
text = await asks([{ ...many, blocked: 'host' }], two.slice(0, 2));
assert.ok(!text.includes('data-verb="approve"') && text.includes('data-verb="deny"'), text);
text = await asks([{ ...many, requests: 1, sources: 1 }], two.slice(0, 1));
assert.ok(text.includes('data-id="a1"') && !text.includes('Approve all'), text);
text = await show({ ...same, blocking: blocking({ allowed: [{ id: many.id, host: 'web-1', deed: 'passwords', until: at(120) }] }) }, '#protection/blocked');
assert.ok(text.includes('New addresses that attack web-1 are blocked') && text.includes('Ends in 2 hours') && text.includes('data-verb="deny"'), text);

for (const reason of `+string(reasons)+`) {
  const card = (await asks([], [wait('a1', { reason, owner: null })]));
  const plain = (await asks([], [wait('a1', { reason: 'nothing' })]));
  if (reason !== 'owner_address') assert.notEqual(card.replace(/<p>.*?<\/p>/, ''), plain.replace(/<p>.*?<\/p>/, ''), 'no copy for ' + reason);
}
for (const deed of `+string(deeds)+`) {
  const card = (await asks([], [wait('a1', { deed, reason: 'nothing' })]));
  assert.notEqual(card, (await asks([], [wait('a1', { reason: 'nothing' })])), 'no copy for ' + deed);
}
`)
}

func TestPageSaysHowFarAnActionIs(t *testing.T) {
	runScript(t, "const homes = "+missedHomes(t)+blockingPage+openPage+showPage+`
const card = async (more) => {
  const waiting = more.status === 'pending' ? 1 : 0;
  const text = await show({ ...same, actions: [block('a1', more)], blocking: blocking({ active: 1 - waiting, waiting }) }, '#protection/' + (waiting ? 'waiting' : 'blocked'));
  return text.slice(text.indexOf('class="acts"')).split('</section>')[0];
};
for (const [more, shown, never] of [
  [{ expires_at: at(120) }, ['Lifts in 2 hours', 'It used a decoy'], ['did soon']],
  [{ expires_at: at(120), state: 'undoing', failure: 'unreachable' }, ['did soon', 'Not undone yet. KYUU tries again every minute · Cannot connect'], ['Lifts']],
  [{ status: 'applying', state: 'unsure', failure: 'old_script' }, ['did soon', 'Not confirmed yet. KYUU checks every minute · ' + t('oldScript', { host: 'web-1' })], ['did off']],
  [{ status: 'applying', state: 'trial', not_checked: ['sites', 'logins'] }, ['On trial. It stays if the server and its sites still answer', 'Not checked during the trial: the sites, who is logged in'], ['did soon', 'did off']],
  [{ status: 'pending', reason: 'approve_only_mode', owner: { how: 'key', server: 'web-1' } }, ['This is your address · Logged in to web-1 with a key'], []],
  [{ status: 'pending', reason: 'visitors_address', owner: { how: 'visitors', server: '' } }, ['Many visitors share this address'], ['This is your address']],
  [{ status: 'pending', reason: 'undone_before' }, ['The last block was refused or undone', t('canUndo')], []],
  [{ status: 'pending', reason: 'irreversible' }, ['Cannot be undone'], [t('canUndo')]],
  [{ status: 'pending', reason: 'approve_only_mode' }, [t('canUndo')], ['approve_only']],
  [{ reason: 'Blocks the scanner on /login' }, [], ['scanner']],
  ...['nginx', 'caddy', 'cloudflare'].map((engine) => [{ status: 'pending', reason: 'all_visitors', page_rule: { page: 'POST /register', engine, usual: 3, seen: 600, limit: 6, one_in: 100, minutes: 60 } },
    [{ nginx: '6 requests a minute pass, of visitors and attackers together', caddy: '1 of 100 requests passes', cloudflare: 'a check of Cloudflare' }[engine], 'at most 3 requests a minute', 'ends by itself after 60 minutes'], [t('canUndo')]]),
]) {
  const text = await card(more);
  for (const s of shown) assert.ok(text.includes(s), JSON.stringify(more) + ' lacks ' + s + '\n' + text);
  for (const s of never) assert.ok(!text.includes(s), JSON.stringify(more) + ' shows ' + s + '\n' + text);
}

// The counts are of all, the list is not.
const many = { ...same, actions: [block('a1')], blocking: blocking({ active: 133 }) };
assert.ok((await show(many, '#protection')).includes('>133</b>') && (await show(many, '#protection/blocked')).includes(t('more', { n: 132 })));

// What was wrong stays on the page.
const wrong = await show({ ...same, blocking: blocking({ auto: 3, wrong: 3 }), actions: [
  block('a1', { status: 'rolled_back', auto: true, ended: 'mistake' }), block('a2', { status: 'rolled_back', auto: true, ended: 'owner' }),
  block('a3', { status: 'rolled_back', auto: true, ended: 'worse' }), block('a4', { status: 'rolled_back', auto: true, ended: 'manual', subject: '198.51.100.8' }),
] }, '#protection/blocked');
for (const s of ['Blocked by mistake, undone', 'Your address, undone', 'The server or a site stopped answering, undone']) assert.ok(wrong.includes(s), 'lacks ' + s);
assert.ok(!wrong.includes('198.51.100.8'), 'an ordinary undo counts as wrong');
`)
}

func TestPageListsTheAddressesOfTheOwner(t *testing.T) {
	runScript(t, "const homes = "+missedHomes(t)+blockingPage+openPage+showPage+`
const owners = [
  { address: '203.0.113.5', how: 'key', account: 'ops', server: 'web-1', last: at(-120) },
  { address: '203.0.113.6', how: 'password', account: 'ops', server: 'web-2', last: at(0) },
  { address: '203.0.113.7', how: 'hand', account: '', server: '', last: at(-9000) },
  { address: '203.0.113.8', how: 'visitors', account: '', server: '', last: at(-60) },
];
const rules = [{ id: 'web-9', at: at(-1), read: true, ledger: 0, rules: 0, differ: 0, why: '', logins: 'journal' }];
const mine = (d) => show(d, '#protection/owners').then((text) => text.slice(text.indexOf('These are you')));
let text = await mine({ ...same, blocking: blocking({ owners, rules }) });
for (const s of ['KYUU asks you before it blocks these addresses', '203.0.113.5', 'Logged in to web-1 with a key · Last seen 2 hours ago', 'Logged in to web-2 now, with a password<', 'Added by hand<',
  'web-9', 'The login records cannot be read', 'data-owner="203.0.113.5"', 'data-owner=""']) assert.ok(text.includes(s), 'lacks ' + s + '\n' + text);
const [own, shared] = text.split('Addresses that many visitors share');
assert.ok(shared.includes('203.0.113.8') && !own.includes('203.0.113.8'), 'an address of visitors is listed as the own one');
text = await mine({ ...same, interactive: false, blocking: blocking({ owners }) });
assert.ok(text.includes('203.0.113.5') && !text.includes('data-owner'), 'a read-only page offers changes');
assert.ok((await mine({ ...same, blocking: blocking() })).includes('None of your addresses is known yet'));
assert.ok(!(await show({ ...same, blocking: blocking({ enabled: false }) }, '#protection')).includes('#protection/owners'), 'a KYUU that blocks nothing asks for addresses');

// Buttons ask first, and send what the person chose.
const answer = (value, typed) => { page.ask = { showModal() { this.returnValue = value; queueMicrotask(() => this.onclose()); }, querySelector: () => ({ value: typed }) }; };
home = { ...same, blocking: blocking({ owners }) };
globalThis.answers = { '/api/v1/enforcement/owners': home };
answer('yes');
await press({ owner: '203.0.113.5' });
assert.ok(page.ask.innerHTML.includes('Remove 203.0.113.5? KYUU can then block it by itself'));
answer('yes', '198.51.100.9');
await press({ owner: '' });
answer('mistake');
await press({ verb: 'rollback', id: 'a1' });
answer('done');
await press({ verb: 'rollback', id: 'a2' });
answer('');
for (const k of [{ owner: '203.0.113.5' }, { owner: '' }, { verb: 'rollback', id: 'a3' }]) await press(k);
await press({ verb: 'deny', id: 'a4' });
assert.deepEqual(sent, [
  ['/api/v1/enforcement/owners', { address: '203.0.113.5', remove: true }],
  ['/api/v1/enforcement/owners', { address: '198.51.100.9' }],
  ['/api/v1/enforcement/a1/rollback', { reason: 'mistake' }],
  ['/api/v1/enforcement/a2/rollback', {}],
  ['/api/v1/enforcement/a4/deny', {}],
]);
globalThis.fetch = async () => ({ ok: false, status: 400, json: async () => ({ error: 'no address', code: 'address' }) });
answer('yes', 'nonsense');
await press({ owner: '' });
assert.ok(page.trouble.innerHTML.includes(t('notAddress')));
`)
}
