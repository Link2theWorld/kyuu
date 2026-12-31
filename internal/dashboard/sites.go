package dashboard

import (
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
)

// HomeSite is a main domain with the names below it.
type HomeSite struct {
	ID      string   `json:"id"` // the domain
	Name    string   `json:"name,omitempty"`
	Below   []string `json:"below"`
	Picture int64    `json:"picture,omitempty"` // when the one of its home page was taken, in seconds since 1970
	// Search says how it is found. Added is a site that only the person named, and nothing that KYUU reads.
	Search *SiteSearch `json:"search,omitempty"`
	Added  bool        `json:"added,omitempty"`
}

// sharedSecond are names that nobody owns below a country: the owner of a.co.uk is not that of b.co.uk.
var sharedSecond = strings.Fields("com co net org edu gov ac or ne go ltd plc me idv gob nom id asn web gen firm ind sch art blog")

// hosting are names below which each name belongs to somebody else.
var hosting = strings.Fields(`vercel.app netlify.app github.io gitlab.io pages.dev workers.dev web.app firebaseapp.com herokuapp.com
	fly.dev onrender.com up.railway.app azurewebsites.net cloudfront.net run.app appspot.com deno.dev surge.sh r2.dev amazonaws.com`)

// mainDomain returns the domain that somebody registered for a name.
func mainDomain(name string) string {
	labels := strings.Split(name, ".")
	last := func(n int) string { return strings.Join(labels[max(0, len(labels)-n):], ".") }
	for _, h := range hosting {
		if strings.HasSuffix(name, "."+h) {
			return last(strings.Count(h, ".") + 2)
		}
	}
	if n := len(labels); n > 2 && len(labels[n-1]) == 2 && slices.Contains(sharedSecond, labels[n-2]) {
		return last(3)
	}
	return last(2)
}

// homeSites puts each name under its main domain. The zones at Cloudflare are main domains whatever they look like.
func homeSites(names, zones []string) []HomeSite {
	below := make(map[string][]string)
	for _, z := range zones {
		below[z] = []string{}
	}
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		// A label with an underscore holds a proof or a setting for mail, and never a site.
		if strings.HasPrefix(name, "_") || strings.Contains(name, "._") || !strings.Contains(name, ".") {
			continue
		}
		of := ""
		for _, z := range zones {
			if (name == z || strings.HasSuffix(name, "."+z)) && len(z) > len(of) {
				of = z
			}
		}
		if of == "" {
			of = mainDomain(strings.TrimPrefix(name, "*."))
		}
		if below[of] == nil {
			below[of] = []string{}
		}
		if name != of && !slices.Contains(below[of], name) {
			below[of] = append(below[of], name)
		}
	}
	out := make([]HomeSite, 0, len(below))
	for id, list := range below {
		slices.Sort(list)
		out = append(out, HomeSite{ID: id, Below: list})
	}
	slices.SortFunc(out, func(a, b HomeSite) int { return strings.Compare(a.ID, b.ID) })
	return out
}

/* ---------- Pictures of home pages ---------- */

var pictureName = regexp.MustCompile(`^[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$`)

// picture opens the picture of a site. The Mac app takes them, see desktop/macos/main.swift.
func (s *Server) picture(site string) *os.File {
	if s.cfg.PicturesDir == "" || !pictureName.MatchString(site) {
		return nil
	}
	root, err := os.OpenRoot(s.cfg.PicturesDir)
	if err != nil {
		return nil
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(site + ".jpg")
	if err != nil {
		return nil
	}
	return f
}

func (s *Server) pictureTaken(site string) int64 {
	f := s.picture(site)
	if f == nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return 0
	}
	return info.ModTime().Unix()
}

// handleAPIPicture serves GET /api/v1/pictures/<site>.
func (s *Server) handleAPIPicture(w http.ResponseWriter, r *http.Request) {
	f := s.picture(strings.TrimPrefix(r.URL.Path, "/api/v1/pictures/"))
	if f == nil {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "private, max-age=86400") // a new picture has a new address
	http.ServeContent(w, r, "", info.ModTime(), f)
}
