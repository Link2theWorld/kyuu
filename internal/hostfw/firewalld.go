package hostfw

import (
	"strconv"
	"strings"
)

// Firewalld is the state "firewall-cmd --list-all-zones" reports.
type Firewalld struct {
	Running bool
	Zones   []FirewalldZone
}

// FirewalldZone is one zone of firewalld.
type FirewalldZone struct {
	Name       string
	Active     bool
	Default    bool
	Target     string
	Interfaces []string
	Sources    []string
	Services   []string
	Ports      []string // "8443/tcp", "6000-6007/tcp"
	RichRules  []string
}

// parseFirewalld parses the output of firewall-cmd --list-all-zones. It returns nil when the text
// holds no zone.
func parseFirewalld(lines []string) *Firewalld {
	var out *Firewalld
	var zone *FirewalldZone
	rich := false
	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t\r")
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			name, attrs, _ := strings.Cut(line, " ")
			if strings.ContainsAny(name, ":=") {
				zone = nil
				continue
			}
			if out == nil {
				out = &Firewalld{}
			}
			out.Zones = append(out.Zones, FirewalldZone{
				Name:    name,
				Active:  strings.Contains(attrs, "active"),
				Default: strings.Contains(attrs, "default"),
			})
			zone, rich = &out.Zones[len(out.Zones)-1], false
			continue
		}
		if zone == nil {
			continue
		}
		key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if rich && strings.HasPrefix(strings.TrimSpace(line), "rule") {
			zone.RichRules = append(zone.RichRules, strings.TrimSpace(line))
			continue
		}
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		rich = false
		switch key {
		case "target":
			zone.Target = val
		case "interfaces":
			zone.Interfaces = strings.Fields(val)
		case "sources":
			zone.Sources = strings.Fields(val)
		case "services":
			zone.Services = strings.Fields(val)
		case "ports":
			zone.Ports = strings.Fields(val)
		case "rich rules":
			rich = true
			if val != "" {
				zone.RichRules = append(zone.RichRules, val)
			}
		}
	}
	return out
}

// PublicZone returns the zone that handles connections from the internet: the one that holds an
// external interface, else the default zone, else "public".
func (f *Firewalld) PublicZone(uplinks ...string) *FirewalldZone {
	if f == nil {
		return nil
	}
	for _, up := range uplinks {
		for i := range f.Zones {
			for _, name := range f.Zones[i].Interfaces {
				if name == up {
					return &f.Zones[i]
				}
			}
		}
	}
	for i := range f.Zones {
		if f.Zones[i].Default {
			return &f.Zones[i]
		}
	}
	for i := range f.Zones {
		if f.Zones[i].Name == "public" {
			return &f.Zones[i]
		}
	}
	return nil
}

// Ports of the firewalld services that open what KYUU checks.
var firewalldServices = map[string]string{
	"ssh": "22/tcp", "http": "80/tcp", "https": "443/tcp", "cockpit": "9090/tcp", "postgresql": "5432/tcp", "mysql": "3306/tcp",
	"redis": "6379/tcp", "mongodb": "27017/tcp", "grafana": "3000/tcp", "docker-registry": "5000/tcp", "elasticsearch": "9200/tcp",
}

func (z *FirewalldZone) opens(proto string, port int) (rule string, open bool) {
	match := func(spec string) bool {
		ports, pr, _ := strings.Cut(spec, "/")
		lo, hi, ok := parsePortRange(ports)
		return ok && lo <= port && port <= hi && (pr == "" || strings.EqualFold(pr, proto))
	}
	for _, p := range z.Ports {
		if match(p) {
			return "firewalld port " + p + " in zone " + z.Name, true
		}
	}
	for _, s := range z.Services {
		if spec, ok := firewalldServices[s]; ok && match(spec) {
			return "firewalld service " + s + " in zone " + z.Name, true
		}
	}
	return "firewalld zone " + z.Name, strings.EqualFold(z.Target, "ACCEPT")
}

// SpecsFor returns the entries of the zone that open port, as "firewalld <zone> port 6379/tcp",
// "firewalld <zone> service redis" or "firewalld <zone> rule <rich rule>".
func (z *FirewalldZone) SpecsFor(proto string, port int) []string {
	match := func(spec string) bool {
		ports, pr, _ := strings.Cut(spec, "/")
		lo, hi, ok := parsePortRange(ports)
		return ok && lo <= port && port <= hi && (pr == "" || strings.EqualFold(pr, proto))
	}
	var out []string
	for _, p := range z.Ports {
		if match(p) {
			out = append(out, "firewalld "+z.Name+" port "+p)
		}
	}
	for _, s := range z.Services {
		if spec, ok := firewalldServices[s]; ok && match(spec) {
			out = append(out, "firewalld "+z.Name+" service "+s)
		}
	}
	for _, r := range z.RichRules {
		if strings.Contains(r, `port="`+strconv.Itoa(port)+`"`) && strings.Contains(r, "accept") {
			out = append(out, "firewalld "+z.Name+" rule "+r)
		}
	}
	return out
}
