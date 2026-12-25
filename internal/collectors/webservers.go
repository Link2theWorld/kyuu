package collectors

import (
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// readWebServers works out what visitors of the running web servers meet. Their settings are named by the paths that they
// have on the host.
func (l *liveSections) readWebServers(sections map[string]string) {
	unread := func(what, why string) {
		l.Unread = append(l.Unread, UnreadItem{Section: core.WebServersPart, What: what, Reason: why})
	}
	for _, u := range parseUnread(core.WebServersPart, sections["websites"]) {
		if strings.HasPrefix(u.What, "the settings of ") {
			unread(u.What, u.Reason)
		}
	}
	for _, s := range l.WebServers {
		if s.Container != "" && l.container(s.Container) == nil {
			unread("the settings of "+s.Kind+" in "+s.Conf, "KYUU does not know its container")
		}
	}
	for _, f := range website.Fronts(l.WebServers, sections["web_servers"]) {
		box := l.container(f.Container)
		if f.Container != "" && box == nil {
			continue
		}
		w, why := f.WebServer()
		if why != "" {
			unread("the settings of "+f.Kind+" in "+f.Conf, why)
			continue
		}
		if box != nil {
			w.Container, w.Engine, w.Include = box.Name, box.Engine, box.outside(w.Include)
			at := func(port *int, public *bool, file *string) {
				site := website.Site{Port: *port, Public: *public}
				l.publish(box, &site)
				*port, *public, *file = site.Port, site.Public, box.outside(*file)
			}
			for i := range w.TLS {
				at(&w.TLS[i].Port, &w.TLS[i].Public, &w.TLS[i].File)
			}
			for i := range w.Routes {
				at(&w.Routes[i].Port, &w.Routes[i].Public, &w.Routes[i].File)
			}
			for i := range w.VersionLines {
				w.VersionLines[i].File = box.outside(w.VersionLines[i].File)
			}
		}
		l.Fronts = append(l.Fronts, w)
	}
}

func (l *liveSections) webServerFacts(collectorID, targetID string, at time.Time) []core.Fact {
	var out []core.Fact
	for _, w := range l.Fronts {
		out = append(out, stampFact(core.NewFact(collectorID, targetID, core.FactKindHostWebServer, w.Kind+":"+w.Container+":"+w.Conf, w.Data()), at))
	}
	return out
}
