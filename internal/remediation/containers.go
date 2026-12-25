package remediation

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Grant is something that lets the programs in a container take over the host.
type Grant struct {
	Kind GrantKind
	Name string // the capability, or the file or directory of the host
}

// GrantKind tells grants apart.
type GrantKind string

const (
	GrantPrivileged GrantKind = "privileged"
	GrantSocket     GrantKind = "socket"  // of the container engine
	GrantMount      GrantKind = "mount"   // the container can write to what decides who is root
	GrantCluster    GrantKind = "cluster" // it reads what manages the Kubernetes cluster of the host, or all of its pods
	GrantCapability GrantKind = "capability"
)

var (
	engineSocket  = regexp.MustCompile(`(^|/)(docker|podman|containerd|crio|cri-dockerd)\.sock$`)
	takeoverMount = regexp.MustCompile(`^/(etc(/(cron\.[a-z]+|crontab|docker|group|init\.d|ld\.so\.(conf\.d|preload)|pam\.d|passwd|profile(\.d)?|rc\.local|shadow|ssh|sudoers(\.d)?|systemd(/system)?))?|root(/\.ssh)?|home(/[^/]+/\.ssh)?|boot|proc|sys|var/lib/docker)?$`)
	clusterFiles  = regexp.MustCompile(`^/(etc/(kubernetes(/(pki|(admin|super-admin|controller-manager|scheduler)\.conf))?|rancher(/(k3s|rke2)(/(k3s|rke2)\.yaml)?)?)|` +
		`var(/lib(/(etcd|kubelet(/(pki|pods))?|rancher(/(k3s|rke2)(/(agent|server(/(cred|db|tls|token|node-token))?))?)?))?)?|(var/)?run/(containerd|crio|k3s)(/containerd)?)$`)
	// podFiles hold pods that the node starts by itself, with whatever rights they say.
	podFiles     = regexp.MustCompile(`^/(etc/kubernetes|var/lib/rancher/(k3s|rke2)/(agent/pod-|server/))/?manifests$`)
	takeoverCaps = []string{"ALL", "BPF", "DAC_READ_SEARCH", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO"}
)

// Grants returns what lets the programs in the container take over the host. Root alone does not: the engine keeps it
// inside.
func (c HostContainer) Grants() []Grant {
	var out []Grant
	if c.Privileged {
		out = append(out, Grant{Kind: GrantPrivileged})
	}
	for _, m := range c.Mounts {
		readOnly := slices.Contains(c.ReadOnly, m)
		switch {
		case engineSocket.MatchString(m), m == "/run", m == "/var/run", m == "/" && readOnly && c.Root:
			// A socket takes requests on a read-only mount too.
			out = append(out, Grant{GrantSocket, m})
		case c.Root && clusterFiles.MatchString(m):
			out = append(out, Grant{GrantCluster, m})
		case c.Root && !readOnly && (takeoverMount.MatchString(m) || podFiles.MatchString(m)):
			out = append(out, Grant{GrantMount, m})
		}
	}
	for _, name := range c.Caps {
		if c.Root && slices.Contains(takeoverCaps, name) {
			out = append(out, Grant{GrantCapability, name})
		}
	}
	return out
}

// renderContainerLeastPrivilege takes away what lets containers take over the host, and leaves them what their
// programs use now.
func renderContainerLeastPrivilege(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	if h.OldCollector { // it does not print what programs use, nor the lines of a Compose file
		return core.RemediationPlan{Before: []core.PlanNote{note("old_collector")}}
	}
	var plan core.RemediationPlan
	var changed, kept, devices []string
	var notes []core.PlanNote
	compose := &composeRun{host: h, mark: "kyuu-rights"}
	services := map[string]bool{}
	for _, c := range h.Containers {
		service := c.ComposeProject + "/" + c.ComposeService
		if !slices.Contains(sliceFromEvidence(f.Evidence, "containers"), c.Name) || c.ComposeService != "" && services[service] {
			continue
		}
		services[service] = true
		less := lessRightsOf(c)
		switch {
		case less.socket != "":
			notes = append(notes, note("uses_docker", "name", c.Name, "path", less.socket))
			continue
		case slices.Contains(less.total, "containers"):
			notes = append(notes, note("runs_containers", "name", c.Name))
			continue
		case len(less.total) > 0:
			notes = append(notes, note("needs_rights", "name", c.Name, "uses", strings.Join(less.total, ", ")))
			continue
		}
		if instead := compose.make(c, less); instead != nil {
			notes = append(notes, instead...)
			continue
		}
		changed = append(changed, c.Name)
		if len(less.readOnly) > 0 {
			notes = append(notes, note("read_only", "name", c.Name, "paths", strings.Join(less.readOnly, ", ")))
		}
		if keeps := slices.Concat(less.caps, less.devices); len(keeps) > 0 {
			kept = append(kept, c.Name+" "+strings.Join(keeps, ", "))
		}
		for _, d := range less.devices {
			if d != "/dev/net/tun" {
				devices = append(devices, d)
			}
		}
		if less.tunnel || c.NetworkMode == "host" && len(h.Tunnels) > 0 {
			compose.guard = "rights-" + c.ComposeProject // who runs the commands may be logged in through it
		}
	}
	if compose.guard != "" && h.Init != "systemd" {
		return core.RemediationPlan{Before: append([]core.PlanNote{note("need_systemd")}, notes...)}
	}
	if len(changed) > 0 {
		names := strings.Join(changed, ", ")
		plan.Variant = "compose"
		plan.Before = append(plan.Before, note("starts_again", "names", names))
		if compose.guard != "" {
			plan.Before = append(plan.Before, note("cuts_logins", "names", names))
		}
		if len(kept) > 0 {
			plan.Before = append(plan.Before, note("keeps_rights", "rights", strings.Join(kept, "; ")))
		}
		if len(devices) > 0 {
			plan.Before = append(plan.Before, note("needs_devices", "devices", strings.Join(devices, ", ")))
		}
		plan.After = append(plan.After, note("lost_rights", "names", names))
		compose.apply(&plan)
	}
	plan.Before = append(plan.Before, notes...)
	return plan
}

// lessRights takes from a container what lets it take over the host.
type lessRights struct {
	privileged bool     // it has full rights
	dropCaps   []string // capabilities that go
	readOnly   []string // mounts that stay for reading
	unmount    []string // mounts that hand over the host for reading too
	socket     string   // the engine takes requests from it

	// caps and devices are what its programs use of full rights now, and total what only full rights allow.
	caps, devices, total []string
	tunnel               bool // it makes a private network
}

var (
	// totalDevice are the devices that hand over the host by themselves, or whose use needs more than the device.
	totalDevice = regexp.MustCompile(`^(ebpf|containers|/dev/((sd|hd|vd|xvd|nvme|mmcblk|md|dm-|mapper/|loop|sr|zd|nbd|rbd|zfs|disk/).*|fuse|mem|kmem|port|kmsg|autofs))$`)
	// stableDevice is the part of the path of a device that is the same when it is connected again.
	stableDevice = regexp.MustCompile(`^/dev/(net/tun|bus/usb|[^/]+)`)
)

func lessRightsOf(c HostContainer) lessRights {
	var less lessRights
	for _, g := range c.Grants() {
		switch {
		case g.Kind == GrantPrivileged:
			less.privileged = true
		case g.Kind == GrantCapability:
			less.dropCaps = append(less.dropCaps, g.Name)
		case g.Kind == GrantSocket:
			less.socket = g.Name
		case g.Kind == GrantCluster, g.Name == "/":
			less.unmount = append(less.unmount, g.Name)
		default:
			less.readOnly = append(less.readOnly, g.Name)
		}
	}
	network := c.NetworkMode == "host"
	for _, use := range c.Uses {
		if totalDevice.MatchString(use) {
			less.total = append(less.total, use)
			continue
		}
		less.tunnel = less.tunnel || strings.HasPrefix(use, "net:") || use == "/dev/net/tun"
		network = network || less.tunnel || use == "/dev/ppp"
		if d := stableDevice.FindString(use); d != "" && !slices.Contains(less.devices, d) {
			less.devices = append(less.devices, d)
		}
	}
	if !less.privileged {
		less.devices = nil // the container was given them one by one
	} else if network {
		less.caps = []string{"NET_ADMIN"}
	}
	return less
}

func (less lessRights) edit(files []*composeFile) bool {
	if len(less.unmount) > 0 {
		return false // nobody but its owner knows which directories it needs
	}
	var last *composeFile // the one that gives it full rights in the end
	if less.privileged {
		for _, f := range files {
			if v := f.keys["privileged"]; v != nil && !isFalse(v.Value) {
				f.replace(f.at["privileged"])
				last = f
			}
		}
		if last == nil {
			return false
		}
	}
	found := map[string]bool{}
	for _, f := range files {
		var caps, devices []string
		if f == last {
			caps, devices = missing(files, "cap_add", less.caps), missing(files, "devices", less.devices)
		}
		dropCap := func(entry string) string {
			name := strings.TrimPrefix(strings.ToUpper(entry), "CAP_")
			if !slices.Contains(less.dropCaps, name) {
				return entry
			}
			found[name] = true
			return ""
		}
		readOnly := func(entry string) string {
			source, rest, _ := strings.Cut(entry, ":")
			dir := path.Clean(source)
			if !slices.Contains(less.readOnly, dir) {
				return entry
			}
			found[dir] = true
			target, options, _ := strings.Cut(rest, ":")
			var keep []string
			for _, o := range strings.Split(options, ",") {
				if o != "" && o != "rw" && o != "ro" {
					keep = append(keep, o)
				}
			}
			return source + ":" + target + ":" + strings.Join(append(keep, "ro"), ",")
		}
		if !f.changeList("cap_add", dropCap, caps) || !f.changeList("devices", strings.Clone, devices) || !f.changeList("volumes", readOnly, nil) {
			return false
		}
		if volumes := f.keys["volumes"]; volumes != nil {
			for _, v := range volumes.Content {
				if dir := f.readOnlyMount(v, less.readOnly); dir != "" {
					found[dir] = true
				}
			}
		}
	}
	return !slices.ContainsFunc(slices.Concat(less.dropCaps, less.readOnly), func(name string) bool { return !found[name] })
}

// readOnlyMount makes a mount in the long form read-only when it is one of dirs, and returns which.
func (f *composeFile) readOnlyMount(mount *yaml.Node, dirs []string) string {
	if mount.Kind != yaml.MappingNode || mount.Style&yaml.FlowStyle != 0 {
		return ""
	}
	dir, line, target, said := "", 0, 0, 0
	for i := 0; i+1 < len(mount.Content); i += 2 {
		switch key := mount.Content[i]; key.Value {
		case "source":
			dir, line = path.Clean(mount.Content[i+1].Value), key.Line
		case "target":
			target = key.Line
		case "read_only":
			said = key.Line
		}
	}
	if line == mount.Line {
		line = target // the first line has the dash
	}
	switch {
	case !slices.Contains(dirs, dir):
		return ""
	case said > 0:
		f.replace(said, "read_only: true")
	default:
		f.insert(line, "read_only: true")
	}
	return dir
}

func (less lessRights) options(compose bool) []core.PlanNote {
	privileged, capability, device, volume := "--privileged", "--cap-add ", "--device ", "-v "
	if compose {
		privileged, capability, device, volume = "privileged: true", "cap_add: ", "devices: ", "volumes: "
	}
	var leave, add []string
	if less.privileged {
		leave = append(leave, privileged)
	}
	for _, name := range less.dropCaps {
		leave = append(leave, capability+name)
	}
	for _, dir := range less.unmount {
		leave = append(leave, volume+dir+":…")
	}
	for _, name := range less.caps {
		add = append(add, capability+name)
	}
	for _, name := range less.devices {
		add = append(add, device+name)
	}
	for _, dir := range less.readOnly {
		leave, add = append(leave, volume+dir+":…"), append(add, volume+dir+":…:ro")
	}
	out := []core.PlanNote{note("leave_out", "options", strings.Join(leave, ", "))}
	if len(add) > 0 {
		out = append(out, note("add_options", "options", strings.Join(add, ", ")))
	}
	return out
}

// missing returns those of want that no list of the service has yet.
func missing(files []*composeFile, key string, want []string) []string {
	return slices.DeleteFunc(slices.Clone(want), func(name string) bool {
		return slices.ContainsFunc(files, func(f *composeFile) bool {
			return f.keys[key] != nil && slices.ContainsFunc(f.keys[key].Content, func(n *yaml.Node) bool {
				have, _, _ := strings.Cut(strings.TrimPrefix(n.Value, "CAP_"), ":")
				return have == name
			})
		})
	})
}

// isFalse reports whether Compose reads a value as false.
func isFalse(value string) bool {
	return slices.Contains([]string{"false", "no", "off", "n"}, strings.ToLower(value))
}

// renderAIServiceSettings makes an AI service in a container ask who is there.
func renderAIServiceSettings(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	if h.OldCollector {
		return core.RemediationPlan{Before: []core.PlanNote{note("old_collector")}}
	}
	i := slices.IndexFunc(h.Containers, func(c HostContainer) bool { return c.Name == stringFromEvidence(f.Evidence, "container") })
	issues := sliceFromEvidence(f.Evidence, "issues")
	if i < 0 || len(issues) == 0 {
		return core.RemediationPlan{}
	}
	var (
		c             = h.Containers[i]
		plan          core.RemediationPlan
		set           settings
		change        containerChange // set, and more
		byHand        []core.PlanNote // besides the change, when the commands cannot make it
		before, after []core.PlanNote // whoever makes it
		randomKey     = "echo sk-$(openssl rand -hex 24)"
	)
	compose := &composeRun{host: h, mark: "kyuu-login"}
	isSet := func(name string) bool {
		return slices.Contains(c.EnvNames, name) && !slices.Contains(c.Settings, name+"=")
	}
	if strings.Contains(issues[0], "key") && isSet("DATABASE_URL") {
		after = []core.PlanNote{note("old_keys", "name", c.Name)}
	}
	switch issues[0] {
	case "login_off":
		plan.Variant, set = "open-webui-login", settings{{"WEBUI_AUTH", "true"}}
		byHand = []core.PlanNote{note("change_login")}
		plan.Before = []core.PlanNote{note("no_way_back", "name", c.Name)}
		plan.After = []core.PlanNote{note("new_login", "name", c.Name)}
		compose.first = []step{run("docker exec %s python3 -c %s", shellWord(c.Name), shellQuote(newLogin))}
		if isSet("WEBUI_SECRET_KEY") {
			after = []core.PlanNote{note("old_logins", "name", c.Name)} // without it, a new container signs with a new one
		}
	case "signup_open":
		plan.Variant, set = "open-webui-signup", settings{{"ENABLE_SIGNUP", "false"}}
		after = []core.PlanNote{note("old_accounts", "name", c.Name)}
	case "no_key", "default_key":
		file := c.envFiles()[max(len(c.EnvFiles), 1)-1]
		plan.Variant, set = "litellm", settings{{"LITELLM_MASTER_KEY", "${LITELLM_MASTER_KEY:?}"}}
		byHand = []core.PlanNote{note("choose_key", "command", randomKey)}
		plan.After = []core.PlanNote{note("new_key", "name", c.Name, "command", h.command([]step{run("grep ^LITELLM_MASTER_KEY= %s", file)}))}
		salt := ""
		if issues[0] == "default_key" && isSet("DATABASE_URL") && !slices.Contains(c.EnvNames, "LITELLM_SALT_KEY") {
			// Without a salt, LiteLLM has encrypted what is in its database with the old key.
			set, salt = append(set, [2]string{"LITELLM_SALT_KEY", "${LITELLM_SALT_KEY:?}"}), newSalt
		}
		if len(c.ComposeFiles) > 0 {
			compose.first = []step{run("sh -ec %s", shellQuote(fmt.Sprintf(newKey, file, c.ComposeFiles[0], salt)))}
			compose.back = []step{run("sh -ec %s", shellQuote(fmt.Sprintf(oldKey, file)))}
		}
		if !plainText.MatchString(file + strings.Join(c.ComposeFiles, "")) {
			c.ComposeLines = nil // sh would need more quotes than anybody can read
		}
	case "default_key_in_file":
		return core.RemediationPlan{Before: []core.PlanNote{note("key_in_file", "name", c.Name, "command", randomKey)}, After: after}
	case "proxy_auth_off":
		plan.Variant, set = "mcp-inspector", settings{{"DANGEROUSLY_OMIT_AUTH", ""}}
		before = []core.PlanNote{note("starts_programs", "name", c.Name)}
		var ports []int
		for _, s := range h.Sockets {
			if s.Container == c.Name && s.Proto == "tcp" && !slices.Contains(ports, s.Port) {
				ports = append(ports, s.Port)
			}
		}
		if slices.Sort(ports); len(ports) > 0 {
			var names []string
			for _, p := range ports {
				names = append(names, strconv.Itoa(p))
			}
			options, here := forward(ports, func(int) string { return "127.0.0.1" })
			before = append(before, note("host_only", "name", c.Name))
			after = append(after, note("over_ssh", "port", strings.Join(names, ", "), "address", here, "command", h.sshCommand(options...)))
		}
		after = append(after, note("key_in_log", "name", c.Name, "command", h.command([]step{run("docker logs %s 2>&1 | grep -i token", shellWord(c.Name))})))
		// The token alone keeps nobody out: the page gives it to everybody who loads it.
		if c.NetworkMode == "host" {
			set = append(set, [2]string{"HOST", "127.0.0.1"})
		} else {
			change = hostOnly{set, ports}
		}
	}
	if change == nil {
		change = set
	}
	if instead := compose.make(c, change); instead != nil {
		if instead[len(instead)-1].Code == "add_options" {
			instead = append(instead, byHand...)
		}
		return core.RemediationPlan{Before: append(before, instead...), After: after}
	}
	plan.Before = append(append(plan.Before, before...), note("starts_again", "names", c.Name))
	plan.After = append(plan.After, after...)
	compose.apply(&plan)
	if issues[0] == "login_off" {
		plan.Undo = nil
	}
	return plan
}

// newLogin is a program that gives the account of Open WebUI a password of its own while the login is off. Everybody
// is that account until then, with the password admin, which goes on working once the login is on.
const newLogin = `
import json, os, secrets, time, urllib.error, urllib.request
def ask(what, token="", **data):
    request = urllib.request.Request("http://127.0.0.1:" + os.getenv("PORT", "8080") + "/api/v1/auths/" + what, json.dumps(data).encode())
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    return json.load(urllib.request.urlopen(request, timeout=60))
for attempt in range(60):
    try:
        token = ask("signin", email="admin@localhost", password="admin")["token"]
        break
    except OSError as e:
        if getattr(e, "code", 0) in (400, 401, 403):
            raise SystemExit # it has another password already
        time.sleep(5)
password = secrets.token_urlsafe(12) + "-Aa1"
ask("update/password", token, password="admin", new_password=password)
print("admin@localhost", password)
`

// newKey is a script that makes a key and writes it into the file that sets the variables of a Compose file. The old
// key stays there as a comment. oldKey takes all of that back, and removes the file if newKey made it.
const (
	newKey = `file=%s
grep -qsx "# kyuu-login" $file && exit
[ -e $file ] || { umask 077; echo "# kyuu-login file" >$file; chown --reference=%s $file; }
sed -i -E --follow-symlinks "s/^( *(export +)?LITELLM_MASTER_KEY *=)/# kyuu-login: \1/" $file
[ -z "$(tail -c 1 $file)" ] || echo >>$file
key=sk-$(od -An -tx1 -N24 /dev/urandom | tr -d " \n")
echo "# kyuu-login
LITELLM_MASTER_KEY=$key" >>$file%s`
	newSalt = `
echo "# kyuu-login
LITELLM_SALT_KEY=sk-1234" >>$file`
	oldKey = `file=%s
[ -e $file ] || exit 0
new=$(grep -c "^# kyuu-login file" $file) || :
sed -i -E --follow-symlinks "/^# kyuu-login file/d;/^# kyuu-login$/,+1d;s/^# kyuu-login: //" $file
[ $new = 0 ] || grep -q . $file || rm $file`
)

// settings are variables in the environment of a container: pairs of name and value.
type settings [][2]string

func (set settings) edit(files []*composeFile) bool {
	var into *composeFile
	for _, f := range files {
		if env := f.keys["environment"]; env != nil {
			if len(f.names) == 0 {
				return false // written on one line, or taken from elsewhere
			}
			into = f
		}
	}
	if into == nil {
		var entries []string
		for _, s := range set {
			entries = append(entries, s[0]+": "+yamlQuote(s[1]))
		}
		return files[len(files)-1].addKey("environment: {" + strings.Join(entries, ", ") + "}")
	}
	for _, s := range set {
		f, line := into, 0
		for _, other := range files {
			for n, name := range other.names {
				if name == s[0] {
					f, line = other, n
				}
			}
		}
		entry := s[0] + ": " + yamlQuote(s[1])
		if f.keys["environment"].Kind == yaml.SequenceNode {
			entry = "- " + yamlText(s[0]+"="+s[1])
		}
		if line > 0 {
			f.replace(line, entry)
			continue
		}
		for n := range f.names {
			if line == 0 || n < line {
				line = n
			}
		}
		f.insert(line, entry)
	}
	return true
}

func (set settings) options(compose bool) []core.PlanNote {
	return []core.PlanNote{note("add_options", "options", strings.Join(set.words(compose), ", "))}
}

func (set settings) words(compose bool) []string {
	prefix := "-e "
	if compose {
		prefix = "environment: "
	}
	var out []string
	for _, s := range set {
		if strings.HasPrefix(s[1], "${") {
			s[1] = "…"
		}
		out = append(out, prefix+s[0]+"="+s[1])
	}
	return out
}

// hostOnly is settings for a service that only the host goes on reaching, at the ports that it has there.
type hostOnly struct {
	settings
	ports []int
}

// publishedPort is an entry in the ports of a service: the address, the port of the host, and the rest.
var publishedPort = regexp.MustCompile(`^(?:[0-9.]+:|\[[0-9A-Fa-f:.]+\]:)?([0-9]+)(:[0-9]+(?:/tcp)?)$`)

func (o hostOnly) edit(files []*composeFile) bool {
	left, seen := slices.Clone(o.ports), map[string]bool{}
	for _, f := range files {
		ok := f.changeList("ports", func(entry string) string {
			m := publishedPort.FindStringSubmatch(entry)
			if m == nil {
				return entry
			}
			left = slices.DeleteFunc(left, func(p int) bool { return strconv.Itoa(p) == m[1] })
			entry = "127.0.0.1:" + m[1] + m[2]
			if seen[entry] {
				return "" // Compose refuses an entry that is there twice
			}
			seen[entry] = true
			return entry
		}, nil)
		if !ok {
			return false
		}
	}
	return len(left) == 0 && o.settings.edit(files)
}

func (o hostOnly) options(compose bool) []core.PlanNote {
	prefix := "-p "
	if compose {
		prefix = "ports: "
	}
	var leave []string
	add := o.words(compose)
	for _, p := range o.ports {
		leave, add = append(leave, fmt.Sprintf("%s%d:…", prefix, p)), append(add, fmt.Sprintf("%s127.0.0.1:%d:…", prefix, p))
	}
	out := []core.PlanNote{note("add_options", "options", strings.Join(add, ", "))}
	if len(leave) > 0 {
		out = append([]core.PlanNote{note("leave_out", "options", strings.Join(leave, ", "))}, out...)
	}
	return out
}
