package nday

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxScoresPerSync = 2000                // the others follow with the next sync
	scoresFollow     = 14 * 24 * time.Hour // how long after its publication a hole still gets a score
	scoreAgain       = 20 * time.Hour      // between two questions about a hole without one
	scoreRevised     = 7 * 24 * time.Hour  // and about one that has it
)

// cveScore is how bad a hole is, from the record of its CVE. Most are in kernels, whose advisories close hundreds of holes
// at once: those of Debian and Ubuntu score none of them, and the others all together.
type cveScore struct {
	Summary   string    `json:"summary,omitempty"` // begins with the part of the kernel that has the hole
	Vector    string    `json:"vector,omitempty"`  // empty while nobody has scored it
	Published time.Time `json:"published"`
	Asked     time.Time `json:"asked"`
}

func (s cveScore) due(now time.Time) bool {
	wait := scoreAgain
	if s.Vector != "" {
		wait = scoreRevised
	}
	return now.Sub(s.Published) < scoresFollow && now.Sub(s.Asked) >= wait
}

type scoreBundle struct {
	CVEs map[string]cveScore `json:"cves"`
}

func loadScoreFile(path string, required bool, out map[string]cveScore) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if !required && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("nday: %w", err)
	}
	var bundle scoreBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return fmt.Errorf("nday: decode %s: %w", path, err)
	}
	for id, s := range bundle.CVEs {
		out[id] = s
	}
	return nil
}

func (db *IntelDB) score(cve string) cveScore {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.scores[cve]
}

// unscored returns the holes of kernels whose score the database lacks or should ask for again, the newest first. more
// are such holes that the database has no record of. With unfixed, the new holes that wait for an update in other
// programs count as well: Debian copies their scores days later.
func (db *IntelDB) unscored(now time.Time, more []string, unfixed bool) []string {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []string
	ask := func(id string) {
		if s, known := db.scores[id]; strings.HasPrefix(id, "CVE-") && (!known || s.due(now)) {
			out = append(out, id)
		}
	}
	for _, id := range more {
		ask(id)
	}
	for _, v := range db.vulns {
		holes := v.holes()
		if len(holes) == 1 && v.vector() != "" {
			continue
		}
		waits := func() bool {
			at, err := time.Parse(time.RFC3339, v.Published)
			return err == nil && fresh(at, now) && tracker.MatchString(v.ID) && slices.ContainsFunc(v.Affected, func(a osvAffected) bool { return a.firstFix() == "" })
		}
		// Fedora leaves the severity of some updates open.
		unrated := strings.HasPrefix(v.ID, "FEDORA-") && !ratedByWord(v.Summary)
		if slices.ContainsFunc(v.Affected, func(a osvAffected) bool { return kernelSource.MatchString(a.Package.Name) }) || unrated || unfixed && waits() {
			for _, id := range holes {
				ask(id)
			}
		}
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Or(compareCVEs(b, a), strings.Compare(a, b)) })
	return slices.Compact(out)
}

// compareCVEs orders two CVE numbers by year and then by number.
func compareCVEs(a, b string) int {
	parts := func(id string) (year, n int) {
		y, rest, _ := strings.Cut(strings.TrimPrefix(id, "CVE-"), "-")
		year, _ = strconv.Atoi(y)
		n, _ = strconv.Atoi(rest)
		return year, n
	}
	ay, an := parts(a)
	by, bn := parts(b)
	return cmp.Or(cmp.Compare(ay, by), cmp.Compare(an, bn))
}

// syncScores asks OSV for the scores of holes and adds them to the overlay at path. It returns the number of holes that
// have a score now and had none, or another one.
func syncScores(ctx context.Context, client *http.Client, api, path string, ids []string, now time.Time) (news, total int, err error) {
	ids = ids[:min(len(ids), maxScoresPerSync)]
	if len(ids) == 0 {
		return 0, 0, nil
	}
	scores := map[string]cveScore{}
	if err := loadScoreFile(path, false, scores); err != nil {
		clear(scores) // a corrupt overlay is replaced
	}
	records, fetchErrs := fetchRecords(ctx, client, api, ids)
	failed := 0
	for i, id := range ids {
		old := scores[id]
		s := cveScore{Published: old.Published, Asked: now}
		if s.Published.IsZero() {
			s.Published = now
		}
		switch v := records[i]; {
		case errors.Is(fetchErrs[i], errNotFound): // perhaps later
		case fetchErrs[i] != nil || v.ID == "":
			failed++
			continue
		default:
			s.Summary, s.Vector = v.Summary, v.vector()
			if at, err := time.Parse(time.RFC3339, v.Published); err == nil {
				s.Published = at.UTC()
			}
		}
		if s.Vector != old.Vector {
			news++
		}
		scores[id] = s
	}
	if failed > 0 {
		err = fmt.Errorf("%d of %d records could not be fetched", failed, len(ids))
	}
	raw, mErr := json.MarshalIndent(scoreBundle{scores}, "", "  ")
	if mErr == nil {
		mErr = atomicWriteFile(path, raw, 0o600)
	}
	return news, len(scores), errors.Join(err, mErr)
}
