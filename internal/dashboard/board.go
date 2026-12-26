package dashboard

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/board"
)

const (
	boardFetchTimeout = 5 * time.Second
	maxBoardBytes     = 256 << 10
	boardCacheTTL     = time.Hour
	maxBoardRedirects = 3
)

// BoardResponse is returned by GET /api/v1/board.
type BoardResponse struct {
	Open    bool          `json:"open"`
	Updated string        `json:"updated,omitempty"`
	Rows    []board.Entry `json:"rows"`
}

type cachedBoard struct {
	resp    BoardResponse
	expires time.Time
}

// handleAPIBoard fetches the leaderboard when somebody asks for it, and prepares the form on GitHub that adds a row.
func (s *Server) handleAPIBoard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/board" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		s.handleGetBoard(w, r)
		return
	}
	if r.Method == http.MethodPost {
		s.handlePostBoard(w, r)
		return
	}
	w.Header().Set("Allow", "GET, HEAD, POST")
	s.writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
}

func (s *Server) handleGetBoard(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	s.boardMu.Lock()
	if s.boardCache != nil && now.Before(s.boardCache.expires) {
		resp := s.boardCache.resp
		s.boardMu.Unlock()
		s.writeJSON(w, http.StatusOK, resp)
		return
	}
	s.boardMu.Unlock()

	resp, err := s.fetchBoard(r.Context())
	if err != nil {
		s.writeJSONError(w, http.StatusBadGateway, "Could not load the leaderboard")
		return
	}

	s.boardMu.Lock()
	s.boardCache = &cachedBoard{resp: resp, expires: s.now().Add(boardCacheTTL)}
	s.boardMu.Unlock()

	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) fetchBoard(ctx context.Context) (BoardResponse, error) {
	target := cmp.Or(strings.TrimSpace(s.cfg.BoardURL), board.PublicURL)
	fetchCtx, cancel := context.WithTimeout(ctx, boardFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, target, nil)
	if err != nil {
		return BoardResponse{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kyuu")

	origScheme := req.URL.Scheme
	client := &http.Client{
		Timeout: boardFetchTimeout,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) >= maxBoardRedirects {
				return errors.New("too many redirects")
			}
			if origScheme == "https" && next.URL.Scheme != "https" {
				return errors.New("refused redirect from https")
			}
			return nil
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return BoardResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return BoardResponse{Open: false, Rows: []board.Entry{}}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return BoardResponse{}, errors.New("unexpected leaderboard status")
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBoardBytes+1))
	if err != nil {
		return BoardResponse{}, err
	}
	if len(raw) > maxBoardBytes {
		return BoardResponse{}, errors.New("leaderboard file too large")
	}

	updated, rows, err := board.Parse(raw)
	if err != nil {
		return BoardResponse{}, err
	}
	return BoardResponse{Open: true, Updated: updated, Rows: rows}, nil
}

func (s *Server) handlePostBoard(w http.ResponseWriter, r *http.Request) {
	if !s.interactiveEnabled() {
		w.Header().Set("Allow", "GET, HEAD")
		s.writeJSONError(w, http.StatusMethodNotAllowed, "Interactive controls are disabled")
		return
	}
	if !checkMutationOrigin(r, s.resolveExpectedToken() == "") {
		s.writeJSONError(w, http.StatusForbidden, "Cross-origin write request rejected")
		return
	}
	if !onThisComputer(r) {
		s.writeJSONError(w, http.StatusForbidden, "Board submissions are prepared on the computer that runs KYUU")
		return
	}

	// Only Name is read from the request; counts always come from the server's own record.
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := board.CheckName(req.Name); err != nil {
		s.writeCodedError(w, http.StatusBadRequest, &CodedError{Code: CodeBadName, Err: err})
		return
	}

	home, err := s.buildHome(r.Context(), requestAuditActor(r))
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	if home.Record == nil {
		s.writeCodedError(w, http.StatusConflict, &CodedError{Code: CodeRefused, Err: errors.New("no record is available")})
		return
	}

	entry := board.Entry{
		Name:     req.Name,
		Caught:   min(max(home.Record.Caught, 0), board.MaxCount),
		Reported: min(max(home.Record.Reported, 0), board.MaxCount),
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"url": board.IssueURL(entry)})
}
