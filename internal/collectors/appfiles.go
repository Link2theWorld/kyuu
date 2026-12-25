package collectors

import (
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

// allAppFiles is what the script names as unread when its search did not run or did not finish.
const allAppFiles = ".env and Compose files"

// unreadAppFiles lists what the search for the files, their websites and programs missed, and the files that were not
// opened, which are those that not every account may read.
func (l *liveSections) unreadAppFiles(sections map[string]string) []UnreadItem {
	const most = 10
	var out []UnreadItem
	for _, name := range []string{credfile.AppSectionName, "websites", "programs"} {
		out = append(out, parseUnread(core.AppFilesPart, sections[name])...)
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

// usersOf returns the accounts other than root and the owner that need a file.
func (l *liveSections) usersOf(f credfile.FileRecord, accounts []PasswdEntry, groups GroupInfo) []user {
	var out []user
	add := func(program string, uid int, gids []int) {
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
	inSite := false
	for _, s := range l.WebServers {
		inSite = inSite || s.Container == "" && slices.ContainsFunc(s.Roots(), func(root string) bool { return near(root, f.Path) })
	}
	for _, p := range l.Programs {
		// PHP works in the root directory and reads the files of the sites it serves.
		php := strings.HasPrefix(p.Name, "php") || strings.HasPrefix(p.Name, "lsphp") || p.Name == "apache2" || p.Name == "httpd"
		if near(p.Path, f.Path) || php && inSite {
			add(p.Name, p.UID, p.GIDs)
		}
	}
	for _, c := range l.Containers {
		if c.inside(f.Path) == "" {
			continue
		}
		for _, p := range c.Programs {
			add("container "+c.Name, p.UID, p.GIDs)
		}
	}
	// "docker compose" reads both files as the account that types it.
	compose := func(other credfile.FileRecord) bool {
		return other.Class == credfile.ClassComposeFile && path.Dir(other.Path) == path.Dir(f.Path)
	}
	if slices.ContainsFunc(l.AppFiles, compose) {
		for _, a := range accounts {
			if gid := groupID(groups, "docker"); gid >= 0 && IsInteractiveShell(a.Shell) && slices.Contains(groups.UserToGroup[a.Username], "docker") {
				add("docker compose", a.UID, append([]int{gid, a.GID}, groupIDs(groups, a.Username)...))
			}
		}
	}
	return out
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
		users := l.usersOf(*f, accounts, groups)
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
		if sites := l.sitesOf(f); len(sites) > 0 {
			data["websites"] = sites
		}
		fact := core.NewFact(collectorID, targetID, credfile.FactKindAppFile, f.Path, data)
		fact.CollectedAt = at.UTC()
		out = append(out, fact)
	}
	return out
}

// sitesOf returns the websites of the host that hand out a file.
func (l *liveSections) sitesOf(f credfile.FileRecord) []map[string]any {
	var out []map[string]any
	for _, s := range l.WebServers {
		var box *ContainerRuntimeEntry
		for i := range l.Containers {
			if l.Containers[i].ID == s.Container {
				box = &l.Containers[i]
			}
		}
		if s.Container != "" && box == nil {
			continue
		}
		file := f.Path
		if box != nil {
			if file = box.inside(f.Path); file == "" {
				continue
			}
		}
		if f.Closed && !l.serverReads(s, box, f) {
			continue
		}
		for _, site := range s.Sites(file) {
			if box != nil {
				box.publish(&site)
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

// publish gives a website the port at which the host publishes that of the container.
func (c *ContainerRuntimeEntry) publish(site *website.Site) {
	inside, public := site.Port, false
	for _, p := range c.publishedPorts() {
		if p.ContainerPort == inside && p.Proto == "tcp" {
			public = public || !strings.HasPrefix(p.HostIP, "127.") && p.HostIP != "::1"
			site.Port, site.Public = p.HostPort, public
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
	return translate(file, c.Mounts, func(m ContainerMount) (string, string) { return m.Source, m.Destination })
}

// outside returns the path that a file of the container has on the host, or "" for one that is part of the image.
func (c *ContainerRuntimeEntry) outside(file string) string {
	return translate(file, c.Mounts, func(m ContainerMount) (string, string) { return m.Destination, m.Source })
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
