// Command release-age checks the actions, Go modules and container images that a change adds or updates: each is locked, and
// its release is at least a week old.
package main

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const minAge = 7 * 24 * time.Hour

type kind string

const (
	action   kind = "action"
	goModule kind = "Go module"
	image    kind = "image"
)

// dependency is something the repository downloads. Version is what locks it: a commit, a module version or a digest.
type dependency struct {
	kind    kind
	name    string
	version string
}

// place is where a dependency is named, and the release it says it is.
type place struct {
	file    string
	release string
}

var (
	commitID    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func main() {
	base := flag.String("base", "HEAD^1", "Revision to compare with")
	flag.Parse()
	if err := run(*base, os.Getenv("RELEASE_DATE_CHECKED") == "true"); err != nil {
		fmt.Fprintf(os.Stderr, "release-age: %v\n", err)
		os.Exit(1)
	}
}

func run(base string, dateChecked bool) error {
	before, err := dependencies(base)
	if err != nil {
		return err
	}
	after, err := dependencies("HEAD")
	if err != nil {
		return err
	}
	for d := range before {
		delete(after, d)
	}
	if len(after) == 0 {
		fmt.Println("No action, Go module or image was added or updated.")
		return nil
	}

	added := slices.SortedFunc(maps.Keys(after), func(a, b dependency) int {
		return strings.Compare(string(a.kind)+a.name+a.version, string(b.kind)+b.name+b.version)
	})
	releases := newReleases(time.Now().Add(-minAge))
	failed := 0
	for _, d := range added {
		at := after[d]
		label := strings.TrimSpace(fmt.Sprintf("%s %s@%s %s", d.kind, d.name, d.version, at.release))
		err := releases.check(d, at.release)
		var date *dateError
		switch {
		case err == nil:
			fmt.Printf("ok: %s\n", label)
		case errors.As(err, &date) && dateChecked:
			fmt.Printf("::notice file=%s::%s: %v. A maintainer checked it.\n", at.file, label, err)
		default:
			failed++
			fmt.Printf("::error file=%s::%s: %v\n", at.file, label, err)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d did not pass; see \"Merging a Pull Request\" in CONTRIBUTING.md", failed, len(added))
	}
	return nil
}

// dependencies reads what the repository downloads at a revision. The programs of the demo and of the lab are old on purpose.
func dependencies(rev string) (map[dependency]place, error) {
	list, err := git("ls-tree", "-r", "--name-only", rev)
	if err != nil {
		return nil, err
	}
	found := map[dependency]place{}
	for file := range strings.Lines(list) {
		file = strings.TrimSpace(file)
		if strings.HasPrefix(file, "demo/") || strings.Contains(file, "testdata/") {
			continue
		}
		name, ext := path.Base(file), path.Ext(file)
		var read func(string, func(dependency, string)) error
		switch {
		case name == "go.mod":
			read = readGoMod
		case name == "Dockerfile" || ext == ".Dockerfile":
			read = readDockerfile
		case (ext == ".yml" || ext == ".yaml") && (strings.HasPrefix(file, ".github/") || name == "action"+ext):
			read = readWorkflow
		default:
			continue
		}
		text, err := git("show", rev+":"+file)
		if err != nil {
			return nil, err
		}
		if err := read(text, func(d dependency, release string) { found[d] = place{file, release} }); err != nil {
			return nil, fmt.Errorf("%s at %s: %w", file, rev, err)
		}
	}
	return found, nil
}

func git(args ...string) (string, error) {
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}

// readWorkflow finds the actions and images of a workflow or of an action.
func readWorkflow(text string, add func(dependency, string)) error {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return err
	}
	var walk func(*yaml.Node)
	walk = func(n *yaml.Node) {
		for _, child := range n.Content {
			walk(child)
		}
		if n.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i].Value, n.Content[i+1]
			if value.Kind == yaml.AliasNode {
				value = value.Alias
			}
			if value.Kind != yaml.ScalarNode || value.Value == "" {
				continue
			}
			switch {
			case key == "image" || key == "container":
				addImage(strings.TrimPrefix(value.Value, "docker://"), add)
			case key != "uses" || strings.HasPrefix(value.Value, "./"):
			case strings.HasPrefix(value.Value, "docker://"):
				addImage(strings.TrimPrefix(value.Value, "docker://"), add)
			default:
				name, version, _ := strings.Cut(value.Value, "@")
				release := ""
				if words := strings.Fields(strings.TrimLeft(value.LineComment, "# ")); len(words) > 0 {
					release = words[0]
				}
				add(dependency{action, name, version}, release)
			}
		}
	}
	walk(&doc)
	return nil
}

// readDockerfile finds the images a Dockerfile starts from or copies from.
func readDockerfile(text string, add func(dependency, string)) error {
	args, stages := map[string]string{}, map[string]bool{"scratch": true}
	text = strings.ReplaceAll(text, "\\\n", " ")
	for line := range strings.Lines(text) {
		words := strings.Fields(line)
		if len(words) < 2 {
			continue
		}
		switch strings.ToUpper(words[0]) {
		case "ARG":
			name, value, _ := strings.Cut(words[1], "=")
			args[name] = strings.Trim(value, `"'`)
		case "FROM":
			words = slices.DeleteFunc(words[1:], func(w string) bool { return strings.HasPrefix(w, "--") })
			if len(words) == 0 {
				continue
			}
			if ref := os.Expand(words[0], func(name string) string { return args[name] }); !stages[strings.ToLower(ref)] {
				addImage(ref, add)
			}
			if len(words) == 3 && strings.EqualFold(words[1], "as") {
				stages[strings.ToLower(words[2])] = true
			}
		case "COPY":
			for _, w := range words[1:] {
				// A stage can also be named by its number.
				if ref, ok := strings.CutPrefix(w, "--from="); ok && !stages[strings.ToLower(ref)] && strings.Trim(ref, "0123456789") != "" {
					addImage(ref, add)
				}
			}
		}
	}
	return nil
}

// addImage splits a reference such as golang:1.27-alpine@sha256:... into its name, its digest and its tag.
func addImage(ref string, add func(dependency, string)) {
	name, digest, _ := strings.Cut(ref, "@")
	tag := ""
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name, tag = name[:i], name[i+1:]
	}
	add(dependency{image, name, digest}, tag)
}
