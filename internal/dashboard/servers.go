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

// ServerSetup is what the page says about the server that is being connected.
type ServerSetup struct {
	Passphrase string            `json:"passphrase"` // what the form asks for: "new" for a new vault, "old" for a locked one, or ""
	Pending    *PendingServer    `json:"pending"`
	Connected  []ConnectedServer `json:"connected"`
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
// its address, POST /api/v1/servers/move, or removes it, POST /api/v1/servers/remove.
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
		entry, about, prepare := "dashboard.server.connect", req.Host, s.cfg.Servers.ConnectServer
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
