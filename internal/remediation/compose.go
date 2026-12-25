package remediation

import (
	"cmp"
	_ "embed"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// composeFile is what a Compose file says about one service, and the changes to make there.
type composeFile struct {
	path  string
	lines map[int]string // by number, as the audit read them
	keys  map[string]*yaml.Node
	at    map[string]int // the lines of keys
	names map[int]string // the variables of its environment by line
	edits map[string]*composeEdit
}

// composeEdit puts lines in front of a place, or in its place when cut is set.
type composeEdit struct {
	lines []string
	cut   bool
}

var (
	// composeHeader is a line that names a service and says nothing else.
	composeHeader = regexp.MustCompile(`^ +["']?[A-Za-z0-9._-]+["']? *:$`)
	composeName   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	// composePath is a path that single quotes make one word, for a shell and for systemd.
	composePath = regexp.MustCompile(`^/[^'\\$[:cntrl:]]+$`)
)

// composeFilesOf reads the service of a container in the Compose files that name it. ok is false when one of them is
// written in a way that line by line changes would break.
func composeFilesOf(c HostContainer) (files []*composeFile, ok bool) {
	for _, file := range c.ComposeFiles {
		f := &composeFile{
			path: file, lines: map[int]string{}, keys: map[string]*yaml.Node{}, at: map[string]int{}, names: map[int]string{}, edits: map[string]*composeEdit{},
		}
		var numbers []int
		for _, l := range c.ComposeLines {
			if l.File == file {
				f.lines[l.Line] = l.Text
				numbers = append(numbers, l.Line)
			}
		}
		slices.Sort(numbers)
		if len(numbers) < 3 {
			continue // "services:", the service, and what it says
		}
		text := make([]string, numbers[len(numbers)-1])
		for n, line := range f.lines {
			text[n-1] = line
		}
		var doc struct {
			Services map[string]yaml.Node `yaml:"services"`
		}
		if yaml.Unmarshal([]byte(strings.Join(text, "\n")), &doc) != nil || !composeHeader.MatchString(f.lines[numbers[1]]) {
			return nil, false
		}
		service := doc.Services[c.ComposeService]
		for i := 0; i+1 < len(service.Content); i += 2 {
			key := service.Content[i]
			f.keys[key.Value], f.at[key.Value] = service.Content[i+1], key.Line
		}
		if env := f.keys["environment"]; env != nil {
			for _, n := range env.Content {
				if n.Value != "" {
					f.names[n.Line] = n.Value
				}
			}
		}
		files = append(files, f)
	}
	return files, len(files) > 0
}

// Places in a service, as change-compose.sh finds them: "key|entry|which". Which counts the entries that read the same.
// Without an entry, 1 is the line of the key, and 0 is in front of its first entry. newKey is in front of the first key.
const newKey = "||0"

func firstEntry(key string) string { return key + "||0" }

func (f *composeFile) place(line int) string {
	key, start := "", 0
	for name, n := range f.at {
		if n <= line && n > start {
			key, start = name, n
		}
	}
	if start == line {
		return key + "||1"
	}
	text := func(n int) string { return cmp.Or(f.names[n], strings.TrimSpace(f.lines[n])) }
	which := 1
	for n := start + 1; n < line; n++ {
		if text(n) == text(line) {
			which++
		}
	}
	return fmt.Sprintf("%s|%s|%d", key, text(line), which)
}

// insert puts lines in front of a place.
func (f *composeFile) insert(place string, lines ...string) *composeEdit {
	if f.edits[place] == nil {
		f.edits[place] = &composeEdit{}
	}
	e := f.edits[place]
	e.lines = append(e.lines, lines...)
	return e
}

// replace takes a line out and puts others in its place.
func (f *composeFile) replace(line int, with ...string) { f.insert(f.place(line), with...).cut = true }

// addKey gives the service a key of its own. It fails when the service may have the key from elsewhere, which its own
// would replace.
func (f *composeFile) addKey(text string) bool {
	if _, merged := f.keys["<<"]; merged {
		return false
	}
	f.insert(newKey, text)
	return true
}

// changes returns the changes for change-compose.sh. ok is false for a line that has its separator.
func (f *composeFile) changes(service string) (changes []string, ok bool) {
	for _, place := range slices.Sorted(maps.Keys(f.edits)) {
		e, what := f.edits[place], "keep"
		if e.cut {
			what = "cut"
		}
		fields := append(append([]string{f.path, service}, strings.Split(place, "|")...), append([]string{what}, e.lines...)...)
		if strings.Contains(strings.Join(e.lines, "")+f.path, "|") || len(fields) != 6+len(e.lines) {
			return nil, false
		}
		changes = append(changes, strings.Join(fields, "|"))
	}
	return changes, true
}

// changeList changes the entries of a list: to returns what an entry becomes, or "" when it goes. add are new ones.
func (f *composeFile) changeList(key string, to func(entry string) string, add []string) bool {
	list := f.keys[key]
	if list == nil {
		return len(add) == 0 || f.addKey(key+": ["+strings.Join(add, ", ")+"]")
	}
	var entries []string
	changed := map[int]string{}
	for i, n := range list.Content {
		if n.Kind != yaml.ScalarNode {
			entries = append(entries, "") // written over several lines, which stay
			continue
		}
		entry := to(n.Value)
		if entry != n.Value {
			changed[i] = entry
		}
		if entry != "" {
			entries = append(entries, yamlText(entry))
		}
	}
	if len(changed) == 0 && len(add) == 0 {
		return true
	}
	if list.Kind != yaml.SequenceNode || len(list.Content) == 0 {
		return false
	}
	if list.Style&yaml.FlowStyle != 0 {
		if slices.ContainsFunc(list.Content, func(n *yaml.Node) bool { return n.Kind != yaml.ScalarNode || n.Line != f.at[key] }) {
			return false
		}
		var line []string
		if entries = append(entries, add...); len(entries) > 0 {
			line = []string{key + ": [" + strings.Join(entries, ", ") + "]"}
		}
		f.replace(f.at[key], line...)
		return true
	}
	for i, entry := range changed {
		if entry == "" {
			f.replace(list.Content[i].Line)
		} else {
			f.replace(list.Content[i].Line, "- "+yamlText(entry))
		}
	}
	for _, entry := range add {
		f.insert(firstEntry(key), "- "+entry)
	}
	if len(entries)+len(add) == 0 {
		f.replace(f.at[key]) // Compose refuses a key without entries
	}
	return true
}

// yamlText writes a string into a Compose file, in quotes only when it needs them.
func yamlText(s string) string {
	if plainText.MatchString(s) {
		return s
	}
	return yamlQuote(s)
}

func yamlQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// plainText is a string that needs no quotes, neither in YAML nor in a shell.
var plainText = regexp.MustCompile(`^[A-Za-z0-9_./][A-Za-z0-9_./:=@+-]*$`)

// containerChange is a change to the way a container is made.
type containerChange interface {
	// edit makes the change in the Compose files. It returns false when what has to change is not there.
	edit(files []*composeFile) bool
	// want is what Compose reads about a service after it, as patterns for change-compose.sh.
	want(service string) []string
	// options describes the change to a person, in the words of a Compose file or as options of docker run.
	options(compose bool) []core.PlanNote
}

// composeRun collects changes to services of Compose files, and starts the services again.
type composeRun struct {
	host  *Host
	mark  string // start of the marks on the lines that it writes and takes out
	guard string // name of the automatic undo, for changes that can cut off who makes them
	check bool   // the containers may not run with the new settings, and get the old ones back then

	last     string   // command for what comes after the change in the files, with the mark as $1
	vars     []string // that last sets for Compose: "NAME=value", with a value for the check of the files
	undo     func(mark string) []step
	projects []*composeProject
}

// composeProject is a project with services that change.
type composeProject struct {
	name                string
	compose             string // the command line of Compose for it
	files               []string
	services            []string
	read, changes, want []string
}

// make adds a change to a container, or returns what to do in place of it.
func (r *composeRun) make(c HostContainer, what containerChange) []core.PlanNote {
	byHand := func() []core.PlanNote {
		return append([]core.PlanNote{note("by_hand", "name", c.Name, "file", c.ComposeFiles[len(c.ComposeFiles)-1])}, what.options(true)...)
	}
	switch {
	case c.PaaS != "":
		panel := strings.ToUpper(c.PaaS[:1]) + c.PaaS[1:]
		return append([]core.PlanNote{note("by_panel", "name", c.Name, "panel", panel)}, what.options(true)...)
	case c.UnitFile != "":
		again := r.host.command([]step{run("systemctl daemon-reload"), run("systemctl restart %s", shellWord(c.Unit))})
		return append([]core.PlanNote{note("by_service", "name", c.Name, "file", c.UnitFile, "command", strings.Join(strings.Fields(again), " "))}, what.options(false)...)
	case len(c.ComposeFiles) == 0:
		return append([]core.PlanNote{note("create_again", "name", c.Name)}, what.options(false)...)
	case c.Engine == "podman":
		return byHand()
	case len(c.Unset) > 0:
		return r.unset(c)
	case r.host.lacks("compose") && r.host.lacks("docker-compose"):
		return []core.PlanNote{note("need_compose")}
	}
	files, ok := composeFilesOf(c)
	paths := slices.Concat(c.ComposeFiles, c.envFiles(), []string{c.ComposeDir})
	if !ok || !composeName.MatchString(c.ComposeProject) || slices.ContainsFunc(paths, func(p string) bool { return !composePath.MatchString(p) }) || !what.edit(files) {
		return byHand()
	}
	services := []string{c.ComposeService}
	for _, d := range r.host.Containers {
		// What uses the network of a container loses it when the container is made anew.
		if of, ok := strings.CutPrefix(d.NetworkMode, "container:"); !ok || of != c.Name && of != c.ID {
			continue
		}
		if d.ComposeProject != c.ComposeProject || !composeName.MatchString(d.ComposeService) {
			return byHand()
		}
		services = append(services, d.ComposeService)
	}
	var changes []string
	for _, f := range files {
		of, ok := f.changes(c.ComposeService)
		if !ok {
			return byHand()
		}
		changes = append(changes, of...)
	}

	compose := r.host.compose(c)
	i := slices.IndexFunc(r.projects, func(p *composeProject) bool { return p.compose == compose })
	if i < 0 {
		i, r.projects = len(r.projects), append(r.projects, &composeProject{name: c.ComposeProject, compose: compose, files: c.ComposeFiles})
	}
	p := r.projects[i]
	for _, name := range services {
		if !slices.Contains(p.services, name) {
			p.services = append(p.services, name)
		}
	}
	p.read = append(p.read, fmt.Sprint(c.ComposeLines))
	p.changes, p.want = append(p.changes, changes...), append(p.want, what.want(c.ComposeService)...)
	return nil
}

// unset says what to do about variables that only the shell had that started a container.
func (r *composeRun) unset(c HostContainer) (notes []core.PlanNote) {
	var own, lost []string
	for _, name := range c.Unset {
		if slices.Contains([]string{"~", "HOME", "USER", "LOGNAME", "PWD", "PATH", "SHELL", "MAIL", "TERM"}, name) {
			own = append(own, name)
		} else {
			lost = append(lost, name)
		}
	}
	if len(own) > 0 {
		notes = append(notes, note("own_vars", "name", c.Name, "names", strings.Join(own, ", ")))
	}
	if len(lost) > 0 {
		show := `docker inspect -f '{{.Config.Image}} {{json .HostConfig.PortBindings}}{{range .Config.Env}}{{println}}{{.}}{{end}}' ` + shellWord(c.Name)
		notes = append(notes, note("unset_vars", "name", c.Name, "names", strings.Join(lost, ", "), "file", c.envFiles()[0], "command", r.host.command([]step{{run: show}})))
	}
	return notes
}

var (
	//go:embed scripts/change-compose.sh
	changeCompose string
	//go:embed scripts/start-again.sh
	startAgain string
)

// apply puts the changes into the plan.
func (r *composeRun) apply(plan *core.RemediationPlan) {
	var change, back, backUp, starts []step
	for _, p := range r.projects {
		// Each change has a mark of its own: it is made once, and undone without what other changes did.
		mark := r.mark + "-" + shortHash(strings.Join(slices.Concat(p.read, p.changes), "\n"))
		edit := script(changeCompose, mark, strings.Join(p.changes, "\n"), strings.Join(p.want, "\n"), r.last)
		vars := ""
		if len(r.vars) > 0 {
			vars = "env " + strings.Join(r.vars, " ") + " "
		}
		files := slices.DeleteFunc(slices.Clone(p.files), func(file string) bool {
			return !slices.ContainsFunc(p.changes, func(c string) bool { return strings.HasPrefix(c, file+"|") })
		})
		up := run("%s up -d --no-deps %s", p.compose, strings.Join(p.services, " "))
		start := up
		if r.check {
			start.run = script(startAgain, mark, p.name, strings.Join(p.services, " "), strings.Join(files, "\n")).run + " " + p.compose
		}
		starts, backUp = append(starts, up), append(backUp, r.apart(up))
		change = append(change, step{run: edit.run + " " + vars + p.compose}, r.apart(start))
		if r.undo != nil {
			back = append(back, r.undo(mark)...)
		}
		for _, file := range files {
			back = append(back, run("sed -i --follow-symlinks 's/# %[1]s: //;/# %[1]s/d' %[2]s", mark, shellWord(file)))
		}
	}
	if r.guard == "" {
		r.host.apply(plan, change, append(back, starts...))
		return
	}
	// The undo service has no terminal, but may come before Docker after a restart.
	r.host.applyGuarded(plan, r.guard, change, slices.Concat([]step{run("systemctl start docker")}, back, starts))
	plan.Undo = []string{r.host.command(append(back, backUp...))}
}

// apart runs a step outside of the terminal when that may break off: whoever is logged in through a container that starts
// again loses the terminal, and a command in it ends with it.
func (r *composeRun) apart(s step) step {
	if r.guard != "" {
		s.run = "systemd-run --quiet --collect --wait --pipe " + s.run
	}
	return s
}

// compose is the command line of Compose for the project of a container. With other options, Compose starts a second
// set of containers, or the same ones without their settings.
func (h *Host) compose(c HostContainer) string {
	line := "docker compose"
	if c.Engine == "podman" {
		line = "podman compose"
	} else if h.lacks("compose") && !h.lacks("docker-compose") {
		line = "docker-compose"
		if own := "/usr/local/bin/docker-compose"; h.HasPath(own) {
			line = own // where the sudo of Red Hat does not look
		}
	}
	if c.ComposeProject != "" {
		line += " -p " + shellWord(c.ComposeProject)
	}
	if c.ComposeDir != "" && c.ComposeDir != path.Dir(c.ComposeFiles[0]) {
		line += " --project-directory " + shellWord(c.ComposeDir)
	}
	if len(c.EnvFiles) > 0 {
		for _, file := range c.envFiles() {
			line += " --env-file " + shellWord(file)
		}
	}
	for _, file := range c.ComposeFiles {
		line += " -f " + shellWord(file)
	}
	return line
}

// envFiles are the files that set the variables of the Compose files.
func (c HostContainer) envFiles() []string {
	if len(c.EnvFiles) == 0 {
		return []string{path.Join(c.ComposeDir, ".env")}
	}
	files := slices.Clone(c.EnvFiles)
	for i, file := range files {
		if !path.IsAbs(file) {
			files[i] = path.Join(c.ComposeDir, file)
		}
	}
	return files
}

// shellWord writes s as one word of a command, in quotes only when it needs them.
func shellWord(s string) string {
	if plainText.MatchString(s) {
		return s
	}
	return shellQuote(s)
}
