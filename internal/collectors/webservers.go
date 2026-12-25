package collectors

import (
	"slices"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// webServerFacts describes the running web servers. Their settings are named by the paths that they have on the host.
func (l *liveSections) webServerFacts(collectorID, targetID string, at time.Time) []core.Fact {
	var out []core.Fact
	for _, f := range l.Fronts {
		w := website.WebServer{
			Kind: f.Kind, Exe: f.Exe, Conf: f.Conf, Version: f.Version, Rejects: f.Rejects, Others: f.Others,
			Include: f.Include(website.OwnFile), TLS: f.TLS(), Routes: f.Routes(), Believes: f.Believes(),
		}
		w.VersionShown, w.VersionLines = f.VersionShown()
		if f.Container != "" {
			i := slices.IndexFunc(l.Containers, func(c ContainerRuntimeEntry) bool { return c.ID == f.Container })
			if i < 0 {
				continue
			}
			box := &l.Containers[i]
			w.Container, w.Engine, w.Include = box.Name, box.Engine, box.outside(w.Include)
			for i := range w.TLS {
				a := &w.TLS[i]
				site := website.Site{Port: a.Port, Public: a.Public}
				box.publish(&site)
				a.Port, a.Public, a.File = site.Port, site.Public, box.outside(a.File)
			}
			for i := range w.VersionLines {
				w.VersionLines[i].File = box.outside(w.VersionLines[i].File)
			}
			for i := range w.Routes {
				r := &w.Routes[i]
				site := website.Site{Port: r.Port, Public: r.Public}
				box.publish(&site)
				r.Port, r.Public, r.File = site.Port, site.Public, box.outside(r.File)
			}
		}
		out = append(out, stampFact(core.NewFact(collectorID, targetID, core.FactKindHostWebServer, w.Kind+":"+w.Container+":"+w.Conf, w.Data()), at))
	}
	return out
}
