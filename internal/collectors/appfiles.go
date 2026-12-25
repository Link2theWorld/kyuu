package collectors

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// Program is a program, service or job that runs as an account other than root.
type Program struct {
	Name string
	UID  int
	GIDs []int  // the primary group first
	Path string // a file or directory it works with, unless it is in a container
}

// platformDirs are the directories where platforms keep the applications they deploy. They write the .env and Compose
// files there again and again.
var platformDirs = []string{"/data/coolify", "/etc/dokploy", "/opt/1panel"}

// Link is another name of a file or directory.
type Link struct{ Name, Real string }

func parseLinks(section string) []Link {
	var out []Link
	for _, line := range strings.Split(section, "\n") {
		if f := strings.Split(line, "|"); len(f) == 3 && f[0] == "link" && strings.HasPrefix(f[1], "/") && strings.HasPrefix(f[2], "/") {
			out = append(out, Link{f[1], f[2]})
		}
	}
	return out
}

// followMounts finds the directories of containers that were named by a link.
func (l *liveSections) followMounts() {
	for _, c := range l.Containers {
		for i, m := range c.Mounts {
			if at := slices.IndexFunc(l.Links, func(k Link) bool { return k.Name == m.Source }); at >= 0 {
				c.Mounts[i].Real = l.Links[at].Real
			}
		}
	}
}

// namesOf returns the paths that open a file: its own, and those of the links to it.
func (l *liveSections) namesOf(file string) []string {
	out := []string{file}
	for _, k := range l.Links {
		if k.Real == file {
			out = append(out, k.Name)
		}
	}
	return out
}

func parsePrograms(section string) []Program {
	var out []Program
	for _, line := range strings.Split(section, "\n") {
		f := strings.Split(line, "|")
		if len(f) != 5 || f[0] != "program" || !strings.HasPrefix(f[4], "/") {
			continue
		}
		if uid, err := strconv.Atoi(f[2]); err == nil {
			out = append(out, Program{Name: f[1], UID: uid, GIDs: parseGIDs(f[3]), Path: f[4]})
		}
	}
	return out
}

func parseGIDs(list string) []int {
	var out []int
	for _, g := range strings.Split(list, ",") {
		if gid, err := strconv.Atoi(g); err == nil && !slices.Contains(out, gid) {
			out = append(out, gid)
		}
	}
	return out
}

// allAppFiles is what the script names as unread when its search did not run or did not finish, and noDrive the reason
// for a network drive that does not answer.
const (
	allAppFiles = ".env and Compose files"
	noDrive     = "its drive is not there"
)

// unreadAppFiles lists what the search for the files, their websites and programs missed, and the files that were not
// opened, which are those that not every account may read.
func (l *liveSections) unreadAppFiles(sections map[string]string) []UnreadItem {
	const most = 10
	var out []UnreadItem
	for _, name := range []string{credfile.AppSectionName, "websites", "programs", credfile.SectionName} {
		out = append(out, parseUnread(core.AppFilesPart, sections[name])...)
	}
	if strings.Count("\n"+sections[credfile.AppSectionName], "\nfile|") > len(l.AppFiles) {
		out = append(out, UnreadItem{Section: core.AppFilesPart, What: "a .env or Compose file", Reason: "a path with unusual characters"})
	}
	for _, s := range l.WebServers {
		why := s.Unread()
		if s.Container != "" && l.container(s.Container) == nil && len(l.AppFiles) > 0 {
			why = "KYUU does not know its container"
		}
		if why != "" {
			out = append(out, UnreadItem{Section: core.AppFilesPart, What: "the settings of " + s.Kind + " in " + s.Conf, Reason: why})
		}
	}
	closed := 0
	for _, f := range l.AppFiles {
		if !f.Closed {
			continue
		}
		if closed++; closed <= most {
			out = append(out, UnreadItem{Section: core.AppFilesPart, What: f.Path, Reason: core.AppFilesClosed})
		}
	}
	if closed > most {
		out = append(out, UnreadItem{Section: core.AppFilesPart, What: fmt.Sprintf("%d more", closed-most), Reason: core.AppFilesClosed})
	}
	return out
}

// near reports whether a program that works with a path can be the one that reads the file: the path is in the
// directory of the file, or that directory is in the path. "/srv" says nothing about /srv/api/.env.
func near(p, file string) bool {
	dir := path.Dir(file)
	return p == dir || strings.HasPrefix(p, dir+"/") || strings.Count(p, "/") >= 2 && strings.HasPrefix(dir, p+"/")
}

// user is an account that needs a file, with its groups.
type user struct {
	name string // with the program: "www-data (php-fpm8.3)"
	uid  int
	gids []int
}

// usersOf returns the accounts other than root and the owner that need a file. known is false when nothing was found that
// uses it, whatever its account.
func (l *liveSections) usersOf(f credfile.FileRecord, accounts []PasswdEntry, groups GroupInfo) (out []user, known bool) {
	add := func(program string, uid int, gids []int) {
		known = true
		if uid == 0 || uid == f.UID || slices.ContainsFunc(out, func(u user) bool { return u.uid == uid }) {
			return
		}
		name := strconv.Itoa(uid)
		for _, a := range accounts {
			if a.UID == uid {
				name = a.Username
			}
		}
		out = append(out, user{name + " (" + program + ")", uid, gids})
	}
	names := l.namesOf(f.Path)
	nearby := func(p string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return near(p, name) })
	}
	inSite := false
	for _, s := range l.WebServers {
		inSite = inSite || s.Container == "" && slices.ContainsFunc(s.Roots(), nearby)
	}
	for _, p := range l.Programs {
		// PHP works in the root directory and reads the files of the sites it serves.
		php := strings.HasPrefix(p.Name, "php") || strings.HasPrefix(p.Name, "lsphp") || p.Name == "apache2" || p.Name == "httpd"
		if nearby(p.Path) || php && inSite {
			add(p.Name, p.UID, p.GIDs)
		}
	}
	for _, c := range l.Containers {
		if c.inside(f.Path) == "" {
			continue
		}
		known = true
		for _, p := range c.Programs {
			add("container "+c.Name, p.UID, p.GIDs)
		}
	}
	// "docker compose" reads both files as the account that types it.
	compose := func(other credfile.FileRecord) bool {
		return other.Class == credfile.ClassComposeFile && slices.ContainsFunc(names, func(name string) bool { return path.Dir(name) == path.Dir(other.Path) })
	}
	if slices.ContainsFunc(l.AppFiles, compose) {
		known = true
		for _, a := range accounts {
			if gid := groupID(groups, "docker"); gid >= 0 && IsInteractiveShell(a.Shell) && slices.Contains(groups.UserToGroup[a.Username], "docker") {
				add("docker compose", a.UID, append([]int{gid, a.GID}, groupIDs(groups, a.Username)...))
			}
		}
	}
	return out, known
}

func groupID(groups GroupInfo, name string) int {
	for gid, n := range groups.GIDToName {
		if n == name {
			return gid
		}
	}
	return -1
}

func groupIDs(groups GroupInfo, account string) []int {
	var out []int
	for _, name := range groups.UserToGroup[account] {
		out = append(out, groupID(groups, name))
	}
	return out
}

// groupFor returns the group that lets the users of a file read it: the one the file has, another that all of them
// share, or -1. members are the accounts that read the file through the group it has.
func groupFor(f credfile.FileRecord, users []user, members []user) int {
	all := func(gid int, of []user) bool {
		return !slices.ContainsFunc(of, func(u user) bool { return !slices.Contains(u.gids, gid) })
	}
	if all(f.GID, users) {
		return f.GID
	}
	for _, gid := range users[0].gids {
		if all(gid, users) && all(gid, members) {
			return gid
		}
	}
	return -1
}

// addReaders names the group of each file and the accounts besides its owner that work with it.
func (l *liveSections) addReaders(files []credfile.FileRecord, accounts []PasswdEntry, groups GroupInfo) {
	name := func(gid int) string {
		if n := groups.GIDToName[gid]; n != "" {
			return n
		}
		return strconv.Itoa(gid)
	}
	for i := range files {
		f := &files[i]
		f.Group = name(f.GID)
		users, known := l.usersOf(*f, accounts, groups)
		f.NoUserFound = !known
		if len(users) == 0 {
			continue
		}
		var members []user
		for _, a := range accounts {
			gids := append([]int{a.GID}, groupIDs(groups, a.Username)...)
			// Systems come with accounts that nobody logs in to and that run nothing.
			active := IsInteractiveShell(a.Shell) || slices.ContainsFunc(l.Programs, func(p Program) bool { return p.UID == a.UID })
			if active && a.UID != 0 && a.UID != f.UID && slices.Contains(gids, f.GID) && credfile.ParseMode(f.Mode)&0o040 != 0 {
				members = append(members, user{a.Username, a.UID, gids})
			}
		}
		gid := groupFor(*f, users, members)
		if gid >= 0 {
			f.SharedGroup = name(gid)
		} else {
			users = append(users, members...)
		}
		for _, u := range users {
			f.UsedBy = append(f.UsedBy, u.name)
		}
	}
}

// appFileFacts describes the .env and Compose files of a host: who needs each one, the repository that tracks it and
// the websites that hand it out.
func (l *liveSections) appFileFacts(collectorID, targetID string, accounts []PasswdEntry, groups GroupInfo, at time.Time) []core.Fact {
	l.addReaders(l.AppFiles, accounts, groups)
	var out []core.Fact
	for _, f := range l.AppFiles {
		data := credfile.AppFileData(f, at)
		for _, dir := range platformDirs {
			if !strings.HasPrefix(f.Path, dir+"/") {
				continue
			}
			for _, d := range f.Parents {
				if d.Path == dir {
					data["platform_path"], data["platform_mode"] = dir, d.Mode
				}
			}
			var inside []string
			for _, a := range accounts {
				if a.UID != 0 && strings.HasPrefix(a.Home+"/", dir+"/") {
					inside = append(inside, a.Username)
				}
			}
			for _, p := range l.Programs {
				if strings.HasPrefix(p.Path+"/", dir+"/") {
					inside = appendUniqueString(inside, p.Name)
				}
			}
			if len(inside) > 0 {
				data["platform_used_by"] = inside
			}
		}
		if sites := l.Sites[f.Path]; len(sites) > 0 {
			data["websites"] = sites
		}
		if f.Class == credfile.ClassComposeFile {
			env := l.envBeside(f, accounts, groups)
			data["env_used_by"], data["env_shared_group_name"] = env.UsedBy, env.SharedGroup
			if at := slices.IndexFunc(l.Links, func(k Link) bool { return k.Name == env.Path }); at >= 0 {
				data["env_link_path"] = l.Links[at].Real
			}
		}
		fact := core.NewFact(collectorID, targetID, credfile.FactKindAppFile, f.Path, data)
		fact.CollectedAt = at.UTC()
		out = append(out, fact)
	}
	return out
}

// envBeside returns the .env file beside a Compose file, which gets the passwords of that one, with its readers. There
// may be none yet.
func (l *liveSections) envBeside(compose credfile.FileRecord, accounts []PasswdEntry, groups GroupInfo) credfile.FileRecord {
	file := path.Join(path.Dir(compose.Path), ".env")
	if at := slices.IndexFunc(l.AppFiles, func(f credfile.FileRecord) bool { return f.Path == file }); at >= 0 {
		return l.AppFiles[at]
	}
	env := []credfile.FileRecord{{Path: file, Class: credfile.ClassDotenv, Mode: "0600", UID: compose.UID, GID: compose.GID}}
	l.addReaders(env, accounts, groups)
	return env[0]
}

// sitesOf returns the websites of the host that hand out a file.
func (l *liveSections) sitesOf(f credfile.FileRecord) []map[string]any {
	var out []map[string]any
	for _, s := range l.WebServers {
		box := l.container(s.Container)
		if s.Container != "" && box == nil {
			continue
		}
		if box != nil && box.inside(f.Path) == "" || f.Closed && !l.serverReads(s, box, f) {
			continue
		}
		var sites []website.Site
		for _, name := range l.namesOf(f.Path) {
			if box != nil {
				if name = box.inside(name); name == "" {
					continue
				}
			}
			for _, site := range s.Sites(name) {
				// One rule in the settings refuses all files that are called the same.
				same := func(o website.Site) bool {
					return o.File == site.File && o.Line == site.Line && path.Base(o.Path) == path.Base(site.Path)
				}
				if !slices.ContainsFunc(sites, same) {
					sites = append(sites, site)
				}
			}
		}
		for _, site := range sites {
			if box != nil {
				l.publish(box, &site)
			}
			facts := siteFacts(site, l.Network.Address)
			if box != nil {
				facts["container"], facts["engine"] = box.Name, box.Engine
				facts["config_path"] = box.outside(site.Real)
			}
			out = append(out, facts)
		}
	}
	return out
}

// container returns a running container, or nil.
func (l *liveSections) container(id string) *ContainerRuntimeEntry {
	if i := slices.IndexFunc(l.Containers, func(c ContainerRuntimeEntry) bool { return c.ID == id }); i >= 0 && id != "" {
		return &l.Containers[i]
	}
	return nil
}

// publish gives a website in a container the port at which the host publishes that of the container. Without one, only
// the host, other containers and the visitors that Traefik sends there reach it.
func (l *liveSections) publish(box *ContainerRuntimeEntry, site *website.Site) {
	if box.NetworkMode == "host" {
		return
	}
	ports := box.publishedPorts()
	if id, shared := strings.CutPrefix(box.NetworkMode, "container:"); shared {
		if other := l.container(id); other != nil {
			ports = other.publishedPorts()
		}
	}
	for _, svc := range l.Swarm {
		if strings.HasPrefix(box.Name, svc.Name+".") {
			ports = append(ports, svc.Ports...)
		}
	}
	inside := site.Port
	site.Public = box.Routed
	for _, p := range ports {
		if p.ContainerPort == inside && p.Proto == "tcp" {
			site.Port = p.HostPort
			site.Public = site.Public || !strings.HasPrefix(p.HostIP, "127.") && p.HostIP != "::1"
		}
	}
}

func siteFacts(site website.Site, host string) map[string]any {
	return map[string]any{
		"url": site.URL(host), "server": site.Server.Kind, "exe": site.Server.Exe, "main_config_path": site.Server.Conf,
		"config_path": site.Real, "line": site.Line, "fits": site.Fits, "public": site.Public, "trusted": site.Server.Trusted(),
	}
}

// serverReads reports whether the workers of a web server can read a file that not every account may read.
func (l *liveSections) serverReads(s *website.Server, box *ContainerRuntimeEntry, f credfile.FileRecord) bool {
	if s.User() == "root" {
		return true
	}
	programs, dirs := l.Programs, f.Parents
	if box != nil {
		// Of its directories, only those below a mount matter.
		programs = box.Programs
		dirs = slices.DeleteFunc(slices.Clone(dirs), func(d credfile.DirInfo) bool { return box.inside(d.Path) == "" })
	}
	reads := func(mode string, uid, gid int, p Program, bit uint32) bool {
		m := credfile.ParseMode(mode)
		switch {
		case uid == p.UID:
			return m&(bit<<6) != 0
		case slices.Contains(p.GIDs, gid):
			return m&(bit<<3) != 0
		}
		return m&bit != 0
	}
	name := path.Base(s.Exe)
	return slices.ContainsFunc(programs, func(p Program) bool {
		return p.Name == name && reads(f.Mode, f.UID, f.GID, p, 4) &&
			!slices.ContainsFunc(dirs, func(d credfile.DirInfo) bool { return !reads(d.Mode, d.UID, d.GID, p, 1) })
	})
}

// inside returns the path that a file of the host has in the container, or "".
func (c *ContainerRuntimeEntry) inside(file string) string {
	return translate(file, c.Mounts, func(m ContainerMount) (string, string) { return cmp.Or(m.Real, m.Source), m.Destination })
}

// outside returns the path that a file of the container has on the host, or "" for one that is part of the image.
func (c *ContainerRuntimeEntry) outside(file string) string {
	return translate(file, c.Mounts, func(m ContainerMount) (string, string) { return m.Destination, cmp.Or(m.Real, m.Source) })
}

func translate(file string, mounts []ContainerMount, ends func(ContainerMount) (from, to string)) string {
	out, longest := "", -1
	for _, m := range mounts {
		from, to := ends(m)
		if rest, ok := strings.CutPrefix(file, from); ok && (rest == "" || rest[0] == '/') && len(from) > longest {
			out, longest = to+rest, len(from)
		}
	}
	return out
}
