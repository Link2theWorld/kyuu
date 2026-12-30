package collectors

import (
	"cmp"
	"path"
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
		w.Scripts = l.scriptsInUploads(f.Server, box)
		l.Fronts = append(l.Fronts, w)
	}
}

// scriptsInUploads returns the directories for files of visitors in which a web server has PHP run scripts for everybody.
func (l *liveSections) scriptsInUploads(like *website.Server, box *ContainerRuntimeEntry) []website.ScriptDir {
	var out []website.ScriptDir
	for _, s := range l.WebServers {
		if s.Kind != like.Kind || s.Exe != like.Exe || s.Conf != like.Conf || s.Container != like.Container {
			continue
		}
		for _, up := range s.Uploads {
			for _, site := range s.Runs(up.Dir) {
				dir, file := up.Dir, site.Real
				if box != nil {
					l.publish(box, &site)
					dir, file = cmp.Or(box.outside(dir), dir), box.outside(file)
				}
				if site.Public {
					out = append(out, website.ScriptDir{
						Dir: dir, Program: up.Program, URL: site.URL(l.Network.Address), Port: site.Port, File: file, Line: site.Line, Rule: site.RefuseScripts(),
					})
				}
			}
		}
	}
	return out
}

// shopFacts are the programs and libraries of PHP in the directories of the websites. Those of a container are named by
// its host paths, and have none when they are part of the image.
func (l *liveSections) shopFacts(collectorID, targetID string, at time.Time) []core.Fact {
	var out []core.Fact
	seen := map[string]bool{}
	for _, s := range l.WebServers {
		box := l.container(s.Container)
		if s.Container != "" && box == nil {
			continue
		}
		const openSource, commerce = "magento/product-community-edition", "magento/product-enterprise-edition"
		paid := map[string]bool{}
		for _, p := range s.Packages {
			paid[p.File] = paid[p.File] || p.Name == commerce
		}
		for _, p := range s.Packages {
			file := p.File
			if box != nil {
				file = cmp.Or(box.outside(file), box.Name+":"+file)
			}
			if p.Name == commerce {
				p.Name = openSource // which it is made of, and which the advisories name
			}
			if seen[file+"|"+p.Name] {
				continue
			}
			seen[file+"|"+p.Name] = true
			d := DependencyEntry{ManifestPath: file, Ecosystem: "Packagist", Package: p.Name, Version: p.Version, Tool: "composer"}
			if path.Base(file) == "composer.lock" {
				d.LockFile = "composer.lock"
			}
			f := buildRepoDependencyFact(collectorID, targetID, d, at)
			if name := shops[p.Name]; name != "" {
				if p.Name == openSource && paid[p.File] {
					name = "Adobe Commerce"
				}
				f.Data["program"] = name
				if patched := s.PatchesOf(p.File); len(patched) > 0 {
					f.Data["patched"] = patched
				}
			}
			out = append(out, f)
		}
	}
	return out
}

// shops are the web shops that KYUU looks for, by the names of their packages.
var shops = map[string]string{
	"magento/product-community-edition": "Magento Open Source",
	"woocommerce/woocommerce":           "WooCommerce",
	"prestashop/prestashop":             "PrestaShop",
}

func (l *liveSections) webServerFacts(collectorID, targetID string, at time.Time) []core.Fact {
	var out []core.Fact
	for _, w := range l.Fronts {
		out = append(out, stampFact(core.NewFact(collectorID, targetID, core.FactKindHostWebServer, w.Kind+":"+w.Container+":"+w.Conf, w.Data()), at))
	}
	return out
}
