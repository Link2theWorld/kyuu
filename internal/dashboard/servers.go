package dashboard

import (
	"context"
	"net/http"
	"strings"
)

// ServerDesk connects servers to this KYUU and takes them out of it.
type ServerDesk interface {
	ServerSetup() ServerSetup
	// ConnectServer prepares a server. The person then runs the command of ServerSetup, which logs in with their own
	// rights. KYUU starts again with the server when the command is done.
	ConnectServer(ctx context.Context, req ServerRequest) error
	// AllowBlocking prepares a connected server for the second account of KYUU, the one that changes firewall rules. It
	// works like ConnectServer: KYUU has no right there before the person ran the command.
	AllowBlocking(ctx context.Context, req ServerRequest) error
	// MoveServer gives a server another address. It stays the same server: KYUU expects the identity that it knows.
	MoveServer(ctx context.Context, req ServerMove) error
	// RemoveServer forgets a server. What KYUU put on it stays there until the person runs the command of the answer. While
	// KYUU blocks something there it fails with CodeHasBlocks. When KYUU cannot undo that, it fails with CodeBlocksStay or
	// CodeNoFirewall, and works with Anyway.
	RemoveServer(ctx context.Context, req ServerRemoval) (ServerCleanup, error)
	// PlaceDecoys prepares a fake login on each of the named servers, or takes it away. It works like ConnectServer: the
	// person runs the command of ServerSetup.Decoys. A server that has a decoy gets another one.
	PlaceDecoys(ctx context.Context, req DecoyRequest) error
	// TestDecoy tries a made-up name at the server that the decoy points to, and sees whether KYUU notices. It fails with
	// CodeTriedLately soon after another try there: a server may shut out an address whose logins fail.
	TestDecoy(ctx context.Context, id string) (DecoyTest, error)
	// FindServers lists the servers in the SSH settings of the person.
	FindServers(ctx context.Context) (FoundServers, error)
	// BringServers prepares several servers. It works like ConnectServer, with one command for all: ServerSetup.Bring.
	BringServers(ctx context.Context, req BringRequest) error
	// SettleFail2ban does what the person decided about the fail2ban of their servers, and about the addresses that it never
	// blocks. Where that needs rights that KYUU does not have, the person runs the command of ServerSetup.Bring.
	SettleFail2ban(ctx context.Context, req Fail2banRequest) error
	// UndoBring forgets servers, and addresses that came with them, and prepares the command that takes KYUU off all of them.
	UndoBring(ctx context.Context, req UndoRequest) error
}

// ServerRequest is the form of the page.
type ServerRequest struct {
	ID         string `json:"id"` // of a connected server, for AllowBlocking. The address is then that of the server
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Login      string `json:"login"`      // who the person logs in as
	KeyFile    string `json:"key_file"`   // of the person, empty for a password or the usual keys
	Passphrase string `json:"passphrase"` // see ServerSetup.Passphrase
	Lang       string `json:"lang"`
}

// ServerMove is the new address of a server.
type ServerMove struct {
	ID   string `json:"id"`
	Host string `json:"host"`
	Port int    `json:"port"`
}

// ServerRemoval names the server that KYUU is to forget.
type ServerRemoval struct {
	ID   string `json:"id"`
	Lang string `json:"lang"`
	// Anyway removes a server that does not answer. The blocks there stay until they expire.
	Anyway bool `json:"anyway"`
}

// ServerCleanup takes off a server what KYUU put on it. The command logs in with the rights of the person.
type ServerCleanup struct {
	Command string `json:"command"`
	Script  string `json:"script"` // what it runs on the server
}

// DecoyRequest names the servers that get a decoy, or lose it.
type DecoyRequest struct {
	IDs        []string              `json:"ids"`
	Off        bool                  `json:"off"`
	Ways       map[string]DecoyLogin `json:"ways"`       // what the person changed, by the ID of the server
	Passphrase string                `json:"passphrase"` // see ServerSetup.Passphrase
	Lang       string                `json:"lang"`
}

// DecoyLogin is how the person logs in to a server.
type DecoyLogin struct {
	Login   string `json:"login"`
	KeyFile string `json:"key_file"` // empty for a password or the usual keys
}

// DecoyTest is what became of a try. Why is "no_log", "old_script", "unreachable", "login", "locked", "gone" or "not_seen".
type DecoyTest struct {
	Seen    bool   `json:"seen"`
	Seconds int    `json:"seconds"` // until KYUU saw it
	From    string `json:"from"`    // the address that the server saw
	Why     string `json:"why"`     // empty when KYUU saw it
}

// FoundServer is a server in the SSH settings of the person. Name is the word behind ssh that leads there.
type FoundServer struct {
	Name    string `json:"name"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Login   string `json:"login"`
	KeyFile string `json:"-"`
	// No says why KYUU cannot connect it: "connected" already, "jump" for one that is reached through another computer, or
	// "address".
	No string `json:"no"`
}

// FoundServers is what FindServers found. File is where, as the person writes it.
type FoundServers struct {
	File    string        `json:"file"`
	Servers []FoundServer `json:"servers"`
}

// BringRequest names the servers to connect: some of FoundServers, and others with a line for each, as in root@203.0.113.10:22.
type BringRequest struct {
	Names      []string `json:"names"`
	Lines      string   `json:"lines"`
	Passphrase string   `json:"passphrase"` // see ServerSetup.Passphrase
	Lang       string   `json:"lang"`
}

// What becomes of a fail2ban.
const (
	Fail2banReplace = "replace" // KYUU blocks in its place
	Fail2banBoth    = "both"    // KYUU blocks too
	Fail2banReturn  = "return"  // the one that KYUU stopped starts again
)

// Fail2banRequest is a decision about servers with fail2ban. Without a Do they stay as they are.
type Fail2banRequest struct {
	IDs        []string `json:"ids"`
	Do         string   `json:"do"`
	Never      []string `json:"never"` // addresses that KYUU is never to block by itself
	Passphrase string   `json:"passphrase"`
	Lang       string   `json:"lang"`
}

// UndoRequest names the servers that KYUU is to forget, and the addresses that it may block again.
type UndoRequest struct {
	IDs   []string `json:"ids"`
	Never []string `json:"never"`
	Lang  string   `json:"lang"`
}

// Fail2banServer is a server whose fail2ban blocks addresses, or did before KYUU.
type Fail2banServer struct {
	ID string `json:"id"`
	// State is "on", "free" when KYUU may stop it, or "kyuu" while KYUU blocks in its place.
	State  string `json:"state"`
	Blocks bool   `json:"blocks"` // KYUU can block there too
	Waits  bool   `json:"waits"`  // KYUU takes its place as soon as it can block
	Failed bool   `json:"failed"` // and could not stop or start it
}

// NeverBlocked is an address that the fail2ban of some servers never blocks, and that KYUU does not know yet.
type NeverBlocked struct {
	Address string   `json:"address"`
	Servers []string `json:"servers"`
	No      string   `json:"no"` // why KYUU cannot take it over: "name" for the name of a computer, or "wide"
}

// PendingBring waits for a command for several servers: one that connects them, one that lets KYUU block there, or one that
// takes KYUU off them. It stays for a while after its end.
type PendingBring struct {
	Do       string      `json:"do"` // "connect", "block" or "remove"
	Command  string      `json:"command"`
	Script   string      `json:"script"`
	Finished bool        `json:"finished"`
	Servers  []BringStep `json:"servers"`
}

// BringStep is how far the command is with one server. Step and Why are those of DecoyStep.
type BringStep struct {
	ID      string `json:"id"` // for a new server the name that it gets
	Address string `json:"address"`
	Login   string `json:"login"`
	Step    string `json:"step"`
	Why     string `json:"why"`
	Known   bool   `json:"known"` // kyuu.yaml has it
}

// ServerSetup is what the page says about the server that is being connected, and about decoys.
type ServerSetup struct {
	Passphrase string            `json:"passphrase"` // what the form asks for: "new" for a new vault, "old" for a locked one, or ""
	Pending    *PendingServer    `json:"pending"`
	Connected  []ConnectedServer `json:"connected"`
	Ways       []DecoyWay        `json:"ways"`
	Here       []string          `json:"here,omitempty"` // the servers that are the computer that runs KYUU
	Decoys     *PendingDecoys    `json:"decoys"`         // null without a command for decoys
	Bring      *PendingBring     `json:"bring"`          // null without a command for several servers
	Fail2ban   []Fail2banServer  `json:"fail2ban"`
	Never      []NeverBlocked    `json:"never"`
}

// DecoyWay is how KYUU thinks that the person logs in to a server, for a decoy there.
type DecoyWay struct {
	ID string `json:"id"`
	DecoyLogin
	Sure bool   `json:"sure"` // false for the default
	Read bool   `json:"read"` // KYUU reads who logs in there, so a decoy elsewhere can point to it
	No   string `json:"no"`   // why the server can get no decoy: "windows", "account", or ""

	SSH    string `json:"ssh,omitempty"`    // the command that logs in there, or "" without a login that KYUU knows
	Direct bool   `json:"direct,omitempty"` // it goes to an address on the internet, not through a tunnel
}

// PendingDecoys waits for the command that places or removes decoys. It stays for a while after its end.
type PendingDecoys struct {
	Off      bool        `json:"off"`
	Command  string      `json:"command"`
	Script   string      `json:"script"` // what the command runs, without what is in the files
	Finished bool        `json:"finished"`
	Servers  []DecoyStep `json:"servers"`
}

// DecoyStep is how far the command is with one server.
type DecoyStep struct {
	ID    string `json:"id"`
	Step  string `json:"step"` // "wait", "run", "done" or "failed"
	Why   string `json:"why"`  // why it failed: a name as in PendingServer.Why, or "taken". With "done": "stays" or ""
	File  string `json:"file"` // with "stays": the old decoy, which is still there because somebody changed it
	Login string `json:"login"`
}

// PendingServer waits for its command.
type PendingServer struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Login   string `json:"login"`
	KeyFile string `json:"key_file,omitempty"`
	Block   string `json:"block,omitempty"` // the ID of the server, when the command is that of AllowBlocking
	Command string `json:"command"`
	Script  string `json:"script"` // what the command runs
	Failed  bool   `json:"failed"` // the command is done, and KYUU could not add the server
	Why     string `json:"why"`    // why the command failed; servers.js has copy for it. Empty while it runs
}

// ConnectedServer is a server of kyuu.yaml that KYUU logs in to.
type ConnectedServer struct {
	ID      string `json:"id"`
	Address string `json:"address"` // with the port, unless that is 22
}

// handleAPIServers connects a server, POST /api/v1/servers, lets KYUU block there, POST /api/v1/servers/blocking, changes
// its address, POST /api/v1/servers/move, or removes it, POST /api/v1/servers/remove. It also places and removes decoys,
// POST /api/v1/servers/decoys, and tries one, POST /api/v1/servers/decoys/test. For who moves in with many servers it lists
// those that the person has, POST /api/v1/servers/found, connects several, POST /api/v1/servers/bring, and settles what
// becomes of fail2ban, POST /api/v1/servers/fail2ban. POST /api/v1/servers/undo takes that back.
func (s *Server) handleAPIServers(w http.ResponseWriter, r *http.Request) {
	if !s.allowMutation(w, r) {
		return
	}
	if s.cfg.Servers == nil || !OnThisComputer(r) {
		s.writeJSONError(w, http.StatusForbidden, "Servers are connected on the computer that runs KYUU")
		return
	}
	actor := requestAuditActor(r)
	var err error
	switch strings.TrimPrefix(r.URL.Path, "/api/v1/servers") {
	case "", "/blocking":
		var req ServerRequest
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		host := req.Host[strings.LastIndexByte(req.Host, '@')+1:] // some type root:password@server
		entry, about, prepare := "dashboard.server.connect", host, s.cfg.Servers.ConnectServer
		if strings.HasSuffix(r.URL.Path, "/blocking") {
			entry, about, prepare = "dashboard.server.blocking", req.ID, s.cfg.Servers.AllowBlocking
		}
		if err := s.recordConsoleLedger(entry, about, actor, nil); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		err = prepare(r.Context(), req)
	case "/move":
		var req ServerMove
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.recordConsoleLedger("dashboard.server.move", req.ID, actor, nil); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		err = s.cfg.Servers.MoveServer(r.Context(), req)
	case "/remove":
		var req ServerRemoval
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.recordConsoleLedger("dashboard.server.remove", req.ID, actor, nil); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		var cleanup ServerCleanup
		if cleanup, err = s.cfg.Servers.RemoveServer(r.Context(), req); err == nil {
			s.writeJSON(w, http.StatusOK, cleanup)
			return
		}
	case "/decoys":
		var req DecoyRequest
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(req.IDs) == 0 {
			s.writeJSONError(w, http.StatusBadRequest, "No server is chosen")
			return
		}
		do := "place"
		if req.Off {
			do = "remove"
		}
		if err := s.recordConsoleLedger("dashboard.server.decoys", strings.Join(req.IDs, ", "), actor, map[string]string{"do": do}); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		err = s.cfg.Servers.PlaceDecoys(r.Context(), req)
	case "/found":
		var found FoundServers
		if found, err = s.cfg.Servers.FindServers(r.Context()); err == nil {
			s.writeJSON(w, http.StatusOK, found)
			return
		}
	case "/bring":
		var req BringRequest
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.recordConsoleLedger("dashboard.server.bring", strings.Join(req.Names, ", "), actor, nil); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		err = s.cfg.Servers.BringServers(r.Context(), req)
	case "/undo":
		var req UndoRequest
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.recordConsoleLedger("dashboard.server.undo", strings.Join(req.IDs, ", "), actor, nil); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		err = s.cfg.Servers.UndoBring(r.Context(), req)
	case "/fail2ban":
		var req Fail2banRequest
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.recordConsoleLedger("dashboard.server.fail2ban", strings.Join(req.IDs, ", "), actor, map[string]string{"do": req.Do}); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		err = s.cfg.Servers.SettleFail2ban(r.Context(), req)
	case "/decoys/test":
		var req struct {
			ID string `json:"id"`
		}
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.recordConsoleLedger("dashboard.server.decoys.test", req.ID, actor, nil); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		var test DecoyTest
		if test, err = s.cfg.Servers.TestDecoy(r.Context(), req.ID); err == nil {
			s.writeJSON(w, http.StatusOK, test)
			return
		}
	default:
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	if err != nil {
		s.writeCodedError(w, http.StatusBadRequest, err)
		return
	}
	s.writeHome(w, r, http.StatusOK)
}
