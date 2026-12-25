package remediation

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// composeFile is what a Compose file says about one service, and the changes to make there.
type composeFile struct {
	path   string
	lines  map[int]string // by number, as the audit read them
	header int            // the line that names the service
	keys   map[string]*yaml.Node
	at     map[string]int // the lines of keys
	names  map[int]string // the variables of its environment by line
	edits  map[int]*composeEdit
}

// composeEdit puts lines in front of one, or in its place when cut is set.
type composeEdit struct {
	match string // pattern of the line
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
			path: file, lines: map[int]string{}, keys: map[string]*yaml.Node{}, at: map[string]int{}, names: map[int]string{}, edits: map[int]*composeEdit{},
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
		f.header = numbers[1]
		text := make([]string, numbers[len(numbers)-1])
		for n, line := range f.lines {
			text[n-1] = line
		}
		var doc struct {
			Services map[string]yaml.Node `yaml:"services"`
		}
		if yaml.Unmarshal([]byte(strings.Join(text, "\n")), &doc) != nil || !composeHeader.MatchString(f.lines[f.header]) {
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

func (f *composeFile) edit(line int) *composeEdit {
	if f.edits[line] == nil {
		match := regexp.QuoteMeta(strings.TrimSpace(f.lines[line])) + `([[:space:]].*)?`
		if name := f.names[line]; name != "" {
			match = `(- *)?[^A-Za-z0-9_#]?` + name + `([^A-Za-z0-9_].*)?` // the audit does not read the value
		}
		f.edits[line] = &composeEdit{match: match}
	}
	return f.edits[line]
}

// replace takes a line out and puts others in its place.
func (f *composeFile) replace(line int, with ...string) {
	e := f.edit(line)
	e.lines, e.cut = append(e.lines, with...), true
}

// insert puts lines in front of one.
func (f *composeFile) insert(line int, lines ...string) {
	e := f.edit(line)
	e.lines = append(e.lines, lines...)
}

// addKey gives the service a key of its own. It fails when the service may have the key from elsewhere, which its own
// would replace.
func (f *composeFile) addKey(text string) bool {
	if _, merged := f.keys["<<"]; merged {
		return false
	}
	line, ok := f.at["privileged"]
	for _, n := range f.at {
		if !ok && (line == 0 || n < line) {
			line = n
		}
	}
	f.insert(line, text)
	return true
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
		entry := n.Value
		if n.Kind == yaml.ScalarNode {
			if entry = to(n.Value); entry != n.Value {
				changed[i] = entry
			}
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
		f.insert(list.Content[0].Line, "- "+entry)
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

// scripts returns the scripts of sed that make the edits and take them back. Lines that go stay in the file as
// comments. The first script also takes back what it did before, so a second run ends in the same file. ok is false
// for a line that sed would not take.
func (f *composeFile) scripts(mark string) (change, back string, ok bool) {
	head := strings.ReplaceAll(f.lines[f.header], ".", "[.]")
	service := fmt.Sprintf("/^%s/,/^ {0,%d}[^[:space:]#]/", head, len(head)-len(strings.TrimLeft(head, " ")))
	back = fmt.Sprintf("s/# %s: //;/# %s/d", mark, mark)
	var lines []int
	for n := range f.edits {
		lines = append(lines, n)
	}
	slices.Sort(lines)
	change = back
	for _, n := range lines {
		e, with := f.edits[n], ""
		for _, line := range e.lines {
			with += `\1` + strings.NewReplacer(`\`, `\\`, `&`, `\&`).Replace(line) + " # " + mark + `\n`
		}
		if e.cut {
			with += `\1# ` + mark + `: \2`
		} else {
			with += "&"
		}
		if strings.Contains(e.match+with, "|") {
			return "", "", false
		}
		change += fmt.Sprintf(";s|^( *)(%s)$|%s|", e.match, with)
	}
	return service + "{" + change + "}", service + "{" + back + "}", true
}

// containerChange is a change to the way a container is made.
type containerChange interface {
	// edit makes the change in the Compose files. It returns false when what has to change is not there.
	edit(files []*composeFile) bool
	// options describes the change to a person, in the words of a Compose file or as options of docker run.
	options(compose bool) []core.PlanNote
}

// composeRun collects changes to services of Compose files, and starts the services again.
type composeRun struct {
	host  *Host
	mark  string // start of the marks on the lines that it writes and takes out
	guard string // name of the automatic undo, for changes that can cut off who makes them

	first        []step // before the files change
	change, back []step
	starts       []*composeStart
}

// composeStart starts services of a project again.
type composeStart struct {
	compose  string // the command line of Compose for the project
	services []string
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
		return []core.PlanNote{note("unset_vars", "name", c.Name, "names", strings.Join(c.Unset, ", "), "file", c.envFiles()[0])}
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
		if !slices.Contains(services, d.ComposeService) {
			services = append(services, d.ComposeService)
		}
	}
	// Each change has a mark of its own: it is made once, and undone without what other changes did.
	mark := r.mark + "-" + shortHash(fmt.Sprint(c.ComposeLines, what))
	var change, back []step
	for _, f := range files {
		if len(f.edits) == 0 {
			continue
		}
		edit, undo, ok := f.scripts(mark)
		if !ok {
			return byHand()
		}
		file := shellWord(f.path)
		change = append(change, run("sed -i -E --follow-symlinks %s %s", shellQuote(edit), file), run("grep '# %s' %s", mark, file))
		back = append(back, run("sed -i -E --follow-symlinks %s %s", shellQuote(undo), file))
	}
	r.change, r.back = append(r.change, change...), append(r.back, back...)

	compose := r.host.compose(c)
	i := slices.IndexFunc(r.starts, func(s *composeStart) bool { return s.compose == compose })
	if i < 0 {
		i, r.starts = len(r.starts), append(r.starts, &composeStart{compose: compose})
	}
	for _, name := range services {
		if !slices.Contains(r.starts[i].services, name) {
			r.starts[i].services = append(r.starts[i].services, name)
		}
	}
	return nil
}

// apply puts the changes into the plan.
func (r *composeRun) apply(plan *core.RemediationPlan) {
	var starts, apart []step
	for _, s := range r.starts {
		up := fmt.Sprintf("%s up -d --no-deps %s", s.compose, strings.Join(s.services, " "))
		starts = append(starts, step{run: up})
		apart = append(apart, run("systemd-run --quiet --collect --wait --pipe %s", up))
	}
	change, back := slices.Concat(r.first, r.change), r.back
	if r.guard == "" {
		r.host.apply(plan, append(change, starts...), append(back, starts...))
		return
	}
	// Whoever is logged in through a container that starts again may lose the terminal, and a command in it ends with
	// it. The undo service has no terminal, but may come before Docker after a restart.
	r.host.applyGuarded(plan, r.guard, append(change, apart...), slices.Concat([]step{run("systemctl start docker")}, back, starts))
	plan.Undo = []string{r.host.command(append(back, apart...))}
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
