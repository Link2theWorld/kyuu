package dashboard

import (
	"net/http"
	"strconv"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// SpaceUse is what this KYUU takes on the disk, in bytes. Clean lists what nobody needs any more.
type SpaceUse struct {
	Disk   DiskSpace      `json:"disk"`
	Parts  []SpacePart    `json:"parts"`
	Clean  []SpacePart    `json:"clean"`
	Before []BeforeFolder `json:"before"`
	Days   int            `json:"days"`
	Since  string         `json:"since"` // of the oldest record that will be deleted some day
	Busy   bool           `json:"busy"`  // a cleaning, a backup or a restore is at work
}

// DiskSpace is the disk that the records are on. Total is 0 when it does not say.
type DiskSpace struct {
	Free  int64 `json:"free"`
	Total int64 `json:"total"`
}

// SpacePart is one kind of files.
type SpacePart struct {
	Kind string `json:"kind"`
	Size int64  `json:"size"`
}

// BeforeFolder is the data that a restore replaced.
type BeforeFolder struct {
	ID   string `json:"id"`
	Size int64  `json:"size"`
	At   string `json:"at"`
}

// Cleaned is how much smaller the files are, and what stayed.
type Cleaned struct {
	Freed int64       `json:"freed"`
	Left  []CleanLeft `json:"left"`
}

// CleanLeft says why one kind of files is still there. Need is the space that is missing for it.
type CleanLeft struct {
	Kind string `json:"kind"`
	Code string `json:"code"`
	Need int64  `json:"need"`
}

// OldRecords counts the records that are too old for a retention.
type OldRecords struct {
	Traps    int64 `json:"traps"`
	Findings int64 `json:"findings"`
	Facts    int64 `json:"facts"`
	Blocks   int64 `json:"blocks"`
	Digests  int64 `json:"digests"`
	Rest     int64 `json:"rest"`
}

// writeSpace serves GET /api/v1/upkeep/space. It is not in home: the page would draw itself anew with every number.
func (s *Server) writeSpace(w http.ResponseWriter, r *http.Request) {
	use, err := s.cfg.Upkeep.Space(r.Context())
	if err != nil {
		s.writeCodedError(w, http.StatusInternalServerError, err)
		return
	}
	s.writeJSON(w, http.StatusOK, use)
}

// cleanUp serves POST /api/v1/upkeep/clean.
func (s *Server) cleanUp(w http.ResponseWriter, r *http.Request, actor string) error {
	var req struct {
		Before string `json:"before"`
	}
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		return err
	}
	note := func(decision string, freed int64) error {
		detail := map[string]string{"decision": decision, "before": core.SanitizeUntrustedText(req.Before, 32)}
		if decision != "requested" {
			detail["freed"] = strconv.FormatInt(freed, 10)
		}
		return s.recordConsoleLedger("dashboard.upkeep.clean", "kyuu", actor, detail)
	}
	// A full disk has no room for the entry until something is gone. The data from before a restore is no such thing.
	asked := note("requested", 0)
	if asked != nil && (req.Before != "" || FailureCode(asked) != "disk") {
		return errLedgerWrite
	}
	done, err := s.cfg.Upkeep.Clean(r.Context(), req.Before)
	if err != nil {
		return err
	}
	if err := note("done", done.Freed); err != nil && asked != nil {
		return errLedgerWrite
	}
	home, err := s.homeFor(r)
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, struct {
		Cleaned
		Home HomeResponse `json:"home"`
	}{done, home})
	return nil
}

// retain serves POST /api/v1/upkeep/retention. A shorter time deletes records, so the page first asks how many.
func (s *Server) retain(w http.ResponseWriter, r *http.Request, actor string) error {
	var req struct {
		Days int  `json:"days"`
		Sure bool `json:"sure"`
	}
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		return err
	}
	desk, days := s.cfg.Upkeep, strconv.Itoa(req.Days)
	if !req.Sure && req.Days < desk.UpkeepState().RetentionDays {
		would, err := desk.WouldForget(r.Context(), req.Days)
		if err != nil {
			return err
		}
		s.writeJSON(w, http.StatusOK, map[string]OldRecords{"would": would})
		return nil
	}
	if err := s.recordConsoleLedger("dashboard.upkeep.retention", "kyuu", actor, map[string]string{"days": days}); err != nil {
		return errLedgerWrite
	}
	gone, err := desk.Retain(r.Context(), req.Days, req.Sure)
	if err != nil {
		return err
	}
	_ = s.recordConsoleLedger("dashboard.upkeep.retention", "kyuu", actor, map[string]string{
		"decision": "done", "days": days, "traps": strconv.FormatInt(gone.Traps, 10), "findings": strconv.FormatInt(gone.Findings, 10),
		"facts": strconv.FormatInt(gone.Facts, 10), "blocks": strconv.FormatInt(gone.Blocks, 10), "digests": strconv.FormatInt(gone.Digests, 10), "rest": strconv.FormatInt(gone.Rest, 10),
	})
	s.writeHome(w, r, http.StatusOK)
	return nil
}
