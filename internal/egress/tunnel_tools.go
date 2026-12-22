package egress

import (
	"bytes"
	_ "embed"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// TunnelToolCategory is the class of tunnel and remote-control tools.
const TunnelToolCategory = "tunnel_remote_control_tool"

// Classes of tunnel and remote-control tools.
const (
	ToolClassTunnel        = "tunnel"
	ToolClassRemoteControl = "remote_control"
)

// How a tool was recognized.
const (
	ToolMatchBinary  = "binary_name"
	ToolMatchFile    = "file_name"
	ToolMatchUnit    = "unit_name"
	ToolMatchCommand = "command_line"
)

// maxToolCommandBytes bounds the command line given to the patterns.
const maxToolCommandBytes = 4096

//go:embed data/tunnel_tools.yaml
var embeddedTunnelTools []byte

// TunnelTool is one entry of the tunnel_remote_control_tool list.
type TunnelTool struct {
	Name           string   `yaml:"name" json:"name"`
	Display        string   `yaml:"display" json:"display"`
	Class          string   `yaml:"class" json:"class"`
	DualUse        bool     `yaml:"dual_use" json:"dual_use"`
	Source         string   `yaml:"source" json:"source"`
	Binaries       []string `yaml:"binaries" json:"binaries,omitempty"`
	BinaryPatterns []string `yaml:"binary_patterns" json:"binary_patterns,omitempty"`
	Ambiguous      []string `yaml:"ambiguous" json:"ambiguous,omitempty"`
	Files          []string `yaml:"files" json:"files,omitempty"`
	Units          []string `yaml:"units" json:"units,omitempty"`
	Args           []string `yaml:"args" json:"args,omitempty"`
}

// ToolObservation is what is known about one process, service or file. Empty fields are skipped.
type ToolObservation struct {
	Process string // process or service program name
	Path    string // executable path
	Args    string // command line including the program
	Unit    string // service unit or service name
	File    string // path of a file on disk
}

// ToolMatch is a recognized tool.
type ToolMatch struct {
	Tool TunnelTool
	By   []string
	// Renamed is set when the command line belongs to the tool and the program name does not.
	Renamed bool
}

type compiledTool struct {
	tool      TunnelTool
	binaries  map[string]bool
	ambiguous map[string]bool
	files     map[string]bool
	units     map[string]bool
	patterns  []*regexp.Regexp
	args      []*regexp.Regexp
}

type tunnelToolList struct {
	version string
	tools   []compiledTool
}

var (
	tunnelToolsOnce sync.Once
	tunnelTools     *tunnelToolList
	tunnelToolsErr  error
)

func loadTunnelTools() (*tunnelToolList, error) {
	tunnelToolsOnce.Do(func() {
		tunnelTools, tunnelToolsErr = parseTunnelTools(embeddedTunnelTools)
	})
	return tunnelTools, tunnelToolsErr
}

func parseTunnelTools(raw []byte) (*tunnelToolList, error) {
	var file struct {
		Version  string       `yaml:"version"`
		Category string       `yaml:"category"`
		Tools    []TunnelTool `yaml:"tools"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("egress: parse tunnel tool list: %w", err)
	}
	if strings.TrimSpace(file.Version) == "" || file.Category != TunnelToolCategory || len(file.Tools) == 0 {
		return nil, fmt.Errorf("egress: tunnel tool list needs a version, category %q and entries", TunnelToolCategory)
	}
	out := &tunnelToolList{version: file.Version}
	set := func(list []string) map[string]bool {
		m := make(map[string]bool, len(list))
		for _, s := range list {
			m[strings.ToLower(s)] = true
		}
		return m
	}
	for _, t := range file.Tools {
		if t.Name == "" || t.Display == "" || t.Source == "" || (t.Class != ToolClassTunnel && t.Class != ToolClassRemoteControl) {
			return nil, fmt.Errorf("egress: tunnel tool %q: name, display, source and a known class are required", t.Name)
		}
		c := compiledTool{tool: t, binaries: set(t.Binaries), ambiguous: set(t.Ambiguous), files: set(t.Files), units: set(t.Units)}
		for _, p := range t.BinaryPatterns {
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, fmt.Errorf("egress: tunnel tool %q: %w", t.Name, err)
			}
			c.patterns = append(c.patterns, re)
		}
		for _, p := range t.Args {
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, fmt.Errorf("egress: tunnel tool %q: %w", t.Name, err)
			}
			c.args = append(c.args, re)
		}
		out.tools = append(out.tools, c)
	}
	return out, nil
}

// TunnelToolListVersion returns the version of the embedded tunnel_remote_control_tool list.
func TunnelToolListVersion() string {
	l, err := loadTunnelTools()
	if err != nil {
		return ""
	}
	return l.version
}

// ToolProgramName reduces a program name or path to the form used in the tool list: base name, lower
// case, without "(deleted)" and ".exe".
func ToolProgramName(s string) string {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "(deleted)"))
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSuffix(strings.ToLower(s), ".exe")
}

func (c compiledTool) hasBinary(name string) bool {
	if name == "" {
		return false
	}
	if c.binaries[name] {
		return true
	}
	for _, re := range c.patterns {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

// MatchTunnelTool recognizes a tunnel or remote-control tool from obs.
func MatchTunnelTool(obs ToolObservation) (ToolMatch, bool) {
	l, err := loadTunnelTools()
	if err != nil {
		return ToolMatch{}, false
	}
	args := strings.TrimSpace(obs.Args)
	if len(args) > maxToolCommandBytes {
		args = args[:maxToolCommandBytes]
	}
	argv0, _, _ := strings.Cut(strings.Trim(args, `"`), " ")
	names := []string{ToolProgramName(obs.Process), ToolProgramName(obs.Path), ToolProgramName(strings.Trim(argv0, `"`))}
	unit := strings.ToLower(strings.TrimSpace(obs.Unit))
	if i := strings.LastIndexByte(unit, '/'); i >= 0 {
		unit = unit[i+1:]
	}
	file := ToolProgramName(obs.File)

	for _, c := range l.tools {
		m := ToolMatch{Tool: c.tool}
		named, ambiguous := false, false
		for _, n := range names {
			named = named || c.hasBinary(n)
			ambiguous = ambiguous || c.ambiguous[n]
		}
		if named {
			m.By = append(m.By, ToolMatchBinary)
		}
		if file != "" && (c.files[file] || c.hasBinary(file)) {
			m.By = append(m.By, ToolMatchFile)
		}
		if unit != "" && c.units[unit] {
			m.By = append(m.By, ToolMatchUnit)
		}
		if args != "" {
			for _, re := range c.args {
				if re.MatchString(args) {
					m.By = append(m.By, ToolMatchCommand)
					m.Renamed = !named && !ambiguous && (names[0] != "" || names[1] != "")
					break
				}
			}
		}
		if len(m.By) == 0 {
			continue
		}
		if ambiguous && !named {
			m.By = append([]string{ToolMatchBinary}, m.By...)
		}
		return m, true
	}
	return ToolMatch{}, false
}
