package dashboard

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/codecopy"
	"github.com/Link2theWorld/kyuu/internal/seo"
)

// SiteDesk looks at how the sites of the person are found, and has an AI change their source code.
type SiteDesk interface {
	// Sites returns what is known about each site, by its domain.
	Sites() map[string]SiteSearch
	Work(site string) (SiteWork, error)
	// CheckSite begins to read a site. Add is for one that KYUU did not know.
	CheckSite(site string) error
	// FixSite has an AI change a copy of the source code. Nothing in the folder of the person changes before ApplySite.
	FixSite(ctx context.Context, req SiteFixRequest) error
	StopSite(site string) error
	// ApplySite writes the files into the folder. seal is that of the changes that the person saw.
	ApplySite(ctx context.Context, site, seal string, files []string, actor string) error
	DropSite(site string) error
	UndoSite(ctx context.Context, site, actor string) error
	// ForgetSite drops what is known about a site. Its source code stays as it is.
	ForgetSite(ctx context.Context, site string) error
}

// States of a SiteFix.
const (
	FixRunning = "running"
	FixReady   = "ready"   // there are changes to look at
	FixNothing = "nothing" // the AI changed nothing
	FixFailed  = "failed"
	FixApplied = "applied" // the changes are in the folder of the person
	FixUndone  = "undone"  // all but the files in Left are as they were
)

// SiteSearch is how a site is found, and the work on that.
type SiteSearch struct {
	Checking bool        `json:"checking,omitempty"`
	Report   *seo.Report `json:"report,omitempty"`
	Folder   string      `json:"folder,omitempty"` // with the source code, as the person chose it
	Fix      *SiteFix    `json:"fix,omitempty"`
	Undo     bool        `json:"undo,omitempty"` // KYUU keeps files as they were before it wrote to the folder
}

// SiteFix is the work of an AI on the source code of a site.
type SiteFix struct {
	State   string     `json:"state"`
	Engine  string     `json:"engine"`
	At      string     `json:"at"`
	Steps   []SiteStep `json:"steps,omitempty"` // the last ones
	Files   int        `json:"files"`
	Added   int        `json:"added"`
	Removed int        `json:"removed"`
	Said    string     `json:"said,omitempty"` // by the AI, at the end
	Why     string     `json:"why,omitempty"`  // it did not finish: "stopped" by the person, "late", "restart", or "ai" when that did not work
	Left    []string   `json:"left,omitempty"`
}

// SiteStep is one thing that the AI did: read, search or write.
type SiteStep struct {
	What string `json:"what"`
	File string `json:"file,omitempty"`
}

// SiteChange is a changed file. Look says why the person should look at it first: "outside" when it names another host,
// "runs" when it adds code that runs, "builds" when the file runs as the site is built, "hidden" when it has letters that
// cannot be seen, "secret" when a password is in the file, "removes" when a lot is gone, "cut" when it is too long to be
// shown whole.
type SiteChange struct {
	codecopy.Change
	Look []string `json:"look,omitempty"`
}

// SiteWork is a SiteSearch with what is too long for every page.
type SiteWork struct {
	SiteSearch
	Changes []SiteChange `json:"changes"`
	Seal    string       `json:"seal,omitempty"`  // stands for exactly these changes
	Brief   string       `json:"brief,omitempty"` // the task, for an AI that KYUU does not start
}

// SiteFixRequest begins the work on a site.
type SiteFixRequest struct {
	Site   string   `json:"site"`
	Folder string   `json:"folder"`
	Engine string   `json:"engine"`
	Items  []string `json:"items"` // of the report; empty is all of them
	Lang   string   `json:"lang"`
	Sure   bool     `json:"sure"` // the folder is the right one, although nothing in it names the site
	Actor  string   `json:"-"`
}

type siteRequest struct {
	Do    string   `json:"do"`
	Files []string `json:"files"`
	Seal  string   `json:"seal"`
	SiteFixRequest
}

// handleAPISites serves GET /api/v1/sites/<site> and POST /api/v1/sites.
func (s *Server) handleAPISites(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		s.writeSiteWork(w, r)
		return
	}
	if !s.allowMutation(w, r) {
		return
	}
	if s.cfg.Sites == nil || s.cfg.Sample || !OnThisComputer(r) {
		s.writeJSONError(w, http.StatusForbidden, "Sites are looked at on the computer that runs KYUU")
		return
	}
	var req siteRequest
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	site, err := seo.SiteName(req.Site)
	if err != nil {
		s.writeCodedError(w, http.StatusBadRequest, &CodedError{Code: CodeNotSite, Err: err})
		return
	}
	req.Site, req.Actor = site, requestAuditActor(r)
	switch req.Do {
	case "check":
		err = s.cfg.Sites.CheckSite(site)
	case "fix":
		err = s.cfg.Sites.FixSite(r.Context(), req.SiteFixRequest)
	case "stop":
		err = s.cfg.Sites.StopSite(site)
	case "apply":
		err = s.cfg.Sites.ApplySite(r.Context(), site, req.Seal, req.Files, req.Actor)
	case "drop":
		err = s.cfg.Sites.DropSite(site)
	case "undo":
		err = s.cfg.Sites.UndoSite(r.Context(), site, req.Actor)
	case "forget":
		err = s.cfg.Sites.ForgetSite(r.Context(), site)
	default:
		err = errors.New("unknown action")
	}
	if err != nil {
		status := http.StatusBadRequest
		if errorCode(err) == CodeBusy {
			status = http.StatusConflict
		}
		s.writeCodedError(w, status, err)
		return
	}
	s.writeHome(w, r, http.StatusOK)
}

// writeSiteWork shows source code, so only the computer that runs KYUU gets it.
func (s *Server) writeSiteWork(w http.ResponseWriter, r *http.Request) {
	site, err := seo.SiteName(strings.TrimPrefix(r.URL.Path, "/api/v1/sites/"))
	if err != nil || s.cfg.Sites == nil || !OnThisComputer(r) {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	work, err := s.cfg.Sites.Work(site)
	if err != nil {
		s.writeCodedError(w, http.StatusBadRequest, err)
		return
	}
	work.Fix = cleanFix(site, work.Fix)
	s.writeJSON(w, http.StatusOK, work)
}

// cleanFix takes the danger out of what the AI said. An address on the site itself has none, and stays readable.
func cleanFix(site string, f *SiteFix) *SiteFix {
	if f == nil {
		return nil
	}
	out, dead := *f, strings.ReplaceAll(site, ".", "[.]")
	out.Said = strings.NewReplacer("hxxps[://]"+dead, "https://"+site, "hxxp[://]"+dead, "http://"+site).Replace(cleanSafeProse(f.Said))
	return &out
}

// addSearch puts what is known about how the sites are found on them. One that only the person named is a site too.
func (s *Server) addSearch(sites []HomeSite) []HomeSite {
	if s.cfg.Sites == nil {
		return sites
	}
	known := s.cfg.Sites.Sites()
	for i := range sites {
		if found, ok := known[sites[i].ID]; ok {
			found.Fix = cleanFix(sites[i].ID, found.Fix)
			sites[i].Search = &found
			delete(known, sites[i].ID)
		}
	}
	for id, found := range known {
		found.Fix = cleanFix(id, found.Fix)
		sites = append(sites, HomeSite{ID: id, Below: []string{}, Added: true, Search: &found})
	}
	return sites
}
