package remediation

import (
	"cmp"
	_ "embed"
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
	GrantSystemd    GrantKind = "systemd" // its socket, or that of the system bus
	GrantMount      GrantKind = "mount"   // the container can write to what decides who is root, or to what root runs
	GrantCluster    GrantKind = "cluster" // it reads what manages the Kubernetes cluster of the host
	GrantCapability GrantKind = "capability"
)

var (
	engineSocket = regexp.MustCompile(`(^|/)(docker|podman|containerd|crio|cri-dockerd)\.sock$`)
	// engineDir has the socket of an engine in it.
	engineDir = regexp.MustCompile(`^(/var)?/run(/(containerd|crio|k3s(/containerd)?|podman|user(/[0-9]+(/podman)?)?))?$`)
	// otherSocket takes requests in another language than that of Docker, which no proxy for Docker understands.
	otherSocket  = regexp.MustCompile(`/(containerd|crio|cri-dockerd|k3s|user/[0-9]+$)`)
	systemd      = regexp.MustCompile(`^(/var)?/run/(dbus(/system_bus_socket)?|systemd(/private)?)$`)
	takeoverCaps = []string{"ALL", "BPF", "DAC_READ_SEARCH", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO"}

	// Whoever can write to one of the first directories, or to anything in the others, decides who is root on the host or
	// what root runs.
	takeoverPath = regexp.MustCompile(`^/((etc|proc|sys|usr|usr/local|var/spool)$|(boot|etc/(anacrontab|apt|bash\.bashrc|bashrc|cron[^/]*|default|docker|environment|group|gshadow|` +
		`init\.d|ld\.so\.[^/]+|logrotate\.d|modprobe\.d|nsswitch\.conf|pam\.d|passwd|polkit-1|profile(\.d)?|rc\.local|security|shadow|ssh|sudo[^/]*|systemd|udev|update-motd\.d)|` +
		`proc/(1|sys|sysrq-trigger)|sys/kernel|(usr/(local/)?)?(bin|lib|lib64|sbin)|var/(lib/(containerd|docker)|spool/cron))(/|$))`)
	// takeoverHome is the same for a home directory: what decides who logs in, and what starts then.
	takeoverHome = regexp.MustCompile(`^/\.(bash_aliases|bash_login|bash_profile|bashrc|(config/(autostart|fish|systemd)|local/bin)(/.*)?|profile|ssh(/(authorized_keys2?|config|environment|rc))?|zlogin|zprofile|zshenv|zshrc)$`)
	homeDir      = regexp.MustCompile(`^(/root|/home/[^/]+)(/|$)`)
	volumeOfData = regexp.MustCompile(`^/var/lib/docker/volumes/.`)
	clusterFiles = regexp.MustCompile(`^/(etc/(kubernetes(/(pki|(admin|super-admin|controller-manager|scheduler)\.conf))?|rancher(/(k3s|rke2)(/(k3s|rke2)\.yaml)?)?)|` +
		`var(/lib(/(etcd|kubelet(/(pki|pods))?|rancher(/(k3s|rke2)(/(agent|server(/(cred|db|tls|token|node-token))?))?)?))?)?|(var/)?run/(containerd|crio|k3s)(/containerd)?)$`)
	// podFiles hold pods that the node starts by itself, with whatever rights they say.
	podFiles = regexp.MustCompile(`^/(etc/kubernetes|var/lib/rancher/(k3s|rke2)/(agent/pod-|server/))/?manifests$`)
)

// dockerPrograms are programs that use the container engine for what they do, by the places where their makers publish
// them. True stands for those that run containers for their user: the socket is what they are for, and no fix ends it.
// The others need little of it, and a proxy in front of the socket can let just that through.
var dockerPrograms = map[string]bool{
	"portainer/portainer": true, "portainer/portainer-ce": true, "portainer/portainer-ee": true, "portainer/agent": true,
	"louislam/dockge": true, "ghcr.io/moghtech/komodo-core": true, "ghcr.io/moghtech/komodo-periphery": true, "ghcr.io/getarcaneapp/arcane": true,
	"selfhostedpro/yacht": true, "lazyteam/lazydocker": true, "docker": true,
	"coollabsio/coolify": true, "coollabsio/coolify-helper": true, "coollabsio/sentinel": true,
	"ghcr.io/coollabsio/coolify": true, "ghcr.io/coollabsio/coolify-helper": true, "ghcr.io/coollabsio/sentinel": true,
	"dokploy/dokploy": true, "caprover/caprover": true, "easypanel/easypanel": true, "dokku/dokku": true, "ghcr.io/runtipi/runtipi": true,
	"dockurr/umbrel": true, "ghcr.io/dockur/umbrel": true, "azukaar/cosmos-server": true,
	"nextcloud/all-in-one": true, "ghcr.io/nextcloud-releases/all-in-one": true,
	"containrrr/watchtower": true, "ghcr.io/containrrr/watchtower": true, "nickfedor/watchtower": true, "ghcr.io/nicholas-fedor/watchtower": true,
	"willfarrell/autoheal": true, "mcuadros/ofelia": true,
	"gitlab/gitlab-runner": true, "registry.gitlab.com/gitlab-org/gitlab-runner": true, "gitea/act_runner": true, "myoung34/github-runner": true,
	"drone/drone-runner-docker": true, "woodpeckerci/woodpecker-agent": true,
	"tecnativa/docker-socket-proxy": true, "ghcr.io/tecnativa/docker-socket-proxy": true, "wollomatic/socket-proxy": true, "11notes/socket-proxy": true,
	"linuxserver/socket-proxy": true, "lscr.io/linuxserver/socket-proxy": true, "ghcr.io/linuxserver/socket-proxy": true,

	"traefik": false, "nginxproxy/nginx-proxy": false, "nginxproxy/docker-gen": false, "nginxproxy/acme-companion": false,
	"ghcr.io/nginx-proxy/nginx-proxy": false, "ghcr.io/nginx-proxy/docker-gen": false, "ghcr.io/nginx-proxy/acme-companion": false,
	"jwilder/nginx-proxy": false, "jwilder/docker-gen": false, "lucaslorentz/caddy-docker-proxy": false,
	"amir20/dozzle": false, "ghcr.io/amir20/dozzle": false, "gcr.io/cadvisor/cadvisor": false, "ghcr.io/google/cadvisor": false, "google/cadvisor": false,
	"netdata/netdata": false, "ghcr.io/netdata/netdata": false, "quay.io/netdata/netdata": false, "nicolargo/glances": false, "henrygd/beszel-agent": false,
	"ghcr.io/gethomepage/homepage": false, "ghcr.io/homarr-labs/homarr": false, "ghcr.io/ajnart/homarr": false, "glanceapp/glance": false,
	"louislam/uptime-kuma": false, "crazymax/diun": false, "crowdsecurity/crowdsec": false,
	"offen/docker-volume-backup": false, "telegraf": false, "grafana/promtail": false, "grafana/alloy": false, "grafana/agent": false,
	"timberio/vector": false, "fluent/fluent-bit": false, "docker.elastic.co/beats/filebeat": false, "docker.elastic.co/beats/metricbeat": false,
	"datadog/agent": false, "gcr.io/datadoghq/agent": false, "prom/prometheus": false,
}

// panelProxies are the names under which hosting panels run one of dockerPrograms that others run on their own.
var panelProxies = []string{"coolify-proxy", "dokploy-traefik", "runtipi-reverse-proxy"}

// DockerProgram reports whether the image of the container is one of dockerPrograms, and whether the socket of the
// engine is what it is for.
func (c HostContainer) DockerProgram() (runs, known bool) {
	repository := strings.TrimPrefix(strings.TrimPrefix(core.ImageRepository(c.Image), "index."), "docker.io/")
	runs, known = dockerPrograms[strings.TrimPrefix(repository, "library/")]
	return runs || known && slices.Contains(panelProxies, c.Name), known
}

// Grants returns what lets the programs in the container take over the host, apart from the socket of the engine where
// it is what the container is for. Root alone does not: the engine keeps it inside.
func (c HostContainer) Grants() []Grant {
	var out []Grant
	runs, _ := c.DockerProgram()
	if c.Privileged {
		out = append(out, Grant{Kind: GrantPrivileged})
	}
	for _, m := range c.Mounts {
		readOnly := slices.Contains(c.ReadOnly, m)
		switch {
		case runs && engineSocket.MatchString(m):
		case engineSocket.MatchString(m), engineDir.MatchString(m), m == "/" && readOnly && c.Root:
			// A socket takes requests on a read-only mount too.
			out = append(out, Grant{GrantSocket, m})
		case systemd.MatchString(m) && c.Root && !c.Confined:
			out = append(out, Grant{GrantSystemd, m})
		default:
			if takesOver, _ := c.takesOver(m); !readOnly && (takesOver || c.Root && podFiles.MatchString(m)) {
				out = append(out, Grant{GrantMount, m})
			} else if c.Root && clusterFiles.MatchString(m) {
				out = append(out, Grant{GrantCluster, m})
			}
		}
	}
	for _, name := range c.Caps {
		if c.Root && (slices.Contains(takeoverCaps, name) || name == "SYS_PTRACE" && c.HostPID && !c.Confined) {
			out = append(out, Grant{GrantCapability, name})
		}
	}
	return out
}

// takesOver reports whether a container that can write to a file or directory of the host takes it over that way.
// above is true for a directory that also holds data of its owner, who alone knows which part the container needs.
func (c HostContainer) takesOver(mount string) (yes, above bool) {
	homes := c.Homes
	if c.Root { // it can write to the home directories of all accounts
		if home := homeDir.FindStringSubmatch(mount); home != nil {
			homes = append(slices.Clone(homes), home[1])
		}
		if takeoverPath.MatchString(mount) {
			return !volumeOfData.MatchString(mount), false
		}
		above = slices.Contains([]string{"/", "/home", "/var", "/var/lib"}, mount)
	}
	for _, home := range homes {
		inside, ok := strings.CutPrefix(mount, home)
		if ok && takeoverHome.MatchString(inside) {
			return true, false
		}
		above = above || ok && slices.Contains([]string{"", "/.config", "/.local"}, inside) || strings.HasPrefix(home, strings.TrimSuffix(mount, "/")+"/")
	}
	return above, above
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
	compose := &composeRun{host: h, mark: "kyuu-rights", check: true}
	services := map[string]bool{}
	for _, c := range h.Containers {
		service := c.ComposeProject + "/" + c.ComposeService
		if !slices.Contains(sliceFromEvidence(f.Evidence, "containers"), c.Name) || c.ComposeService != "" && services[service] || len(c.Grants()) == 0 {
			continue
		}
		services[service] = true
		if slices.Contains(c.Uses, "unread") {
			return core.RemediationPlan{Before: []core.PlanNote{note("old_collector")}} // which is the way to run it as root
		}
		less := lessRightsOf(c)
		switch {
		case less.systemd != "" || otherSocket.MatchString(less.socket):
			notes = append(notes, note("controls_host", "name", c.Name, "path", cmp.Or(less.systemd, less.socket)))
			continue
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
	name       string
	privileged bool     // it has full rights
	dropCaps   []string // capabilities that go
	readOnly   []string // mounts that stay for reading
	unmount    []string // mounts with data of the owner, who knows which part of them it needs
	socket     string   // the engine takes requests from it
	systemd    string   // systemd does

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
	less := lessRights{name: c.Name}
	for _, g := range c.Grants() {
		switch {
		case g.Kind == GrantPrivileged:
			less.privileged = true
		case g.Kind == GrantCapability:
			less.dropCaps = append(less.dropCaps, g.Name)
		case g.Kind == GrantSocket:
			less.socket = g.Name
		case g.Kind == GrantCluster:
			less.unmount = append(less.unmount, g.Name)
		case g.Kind == GrantSystemd:
			less.systemd = g.Name
		default:
			if _, above := c.takesOver(g.Name); above {
				less.unmount = append(less.unmount, g.Name)
			} else {
				less.readOnly = append(less.readOnly, g.Name)
			}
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
	if network && (less.privileged || slices.Contains(less.dropCaps, "ALL")) {
		less.caps = []string{"NET_ADMIN"}
	}
	if !less.privileged {
		less.devices = nil // the container was given them one by one
	}
	return less
}

func (less lessRights) edit(files []*composeFile) bool {
	if len(less.unmount) > 0 {
		return false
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
			if name == "ALL" && last == nil && len(missing(files, "cap_add", less.caps)) > 0 {
				return less.caps[0]
			}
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
		f.insert(f.place(line), "read_only: true")
	}
	return dir
}

func (less lessRights) want(service string) []string {
	var out []string
	is := func(sign, key, entry string) { out = append(out, reads(sign, service, key, entry)) }
	if less.privileged {
		is("-", "privileged", "true")
	}
	for _, name := range less.dropCaps {
		is("-", "cap_add", "- (CAP_)?"+name)
	}
	for _, name := range less.caps {
		is("+", "cap_add", "- (CAP_)?"+name)
	}
	for _, name := range less.devices {
		is("+", "devices", "- (source: )?"+regexp.QuoteMeta(name))
	}
	for _, dir := range less.readOnly {
		is("-", "volumes", "- ((.*[|])?source: )?"+regexp.QuoteMeta(dir)+"/?")
	}
	return out
}

// reads is a pattern for change-compose.sh: Compose reads the entry, or the start of one, with the sign +, and does not
// read it with -.
func reads(sign, service, key, entry string) string {
	return fmt.Sprintf("%s^%s[|]%s[|]%s([:|]|$)", sign, regexp.QuoteMeta(service), key, entry)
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
	for _, name := range less.caps {
		add = append(add, capability+name)
	}
	for _, name := range less.devices {
		add = append(add, device+name)
	}
	for _, dir := range less.readOnly {
		leave, add = append(leave, volume+dir+":…"), append(add, volume+dir+":…:ro")
	}
	var out []core.PlanNote
	if len(leave) > 0 {
		out = append(out, note("leave_out", "options", strings.Join(leave, ", ")))
	}
	if len(add) > 0 {
		out = append(out, note("add_options", "options", strings.Join(add, ", ")))
	}
	if len(less.unmount) > 0 {
		out = append(out, note("mount_less", "name", less.name, "paths", strings.Join(less.unmount, ", ")))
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
		salt          string
	)
	compose := &composeRun{host: h, mark: "kyuu-login"}
	isSet := func(name string) bool {
		return slices.Contains(c.EnvNames, name) && !slices.Contains(c.Settings, name+"=")
	}
	if webUI := issues[0] == "login_off" || issues[0] == "signup_open"; webUI && !isSet("DATABASE_URL") && !isSet("DATA_DIR") &&
		!slices.ContainsFunc(c.MountPoints, func(at string) bool { return strings.HasPrefix(webUIData+"/", at+"/") }) {
		dir := path.Join(cmp.Or(c.ComposeDir, "/opt"), "open-webui-data")
		copyOut := h.command([]step{run("docker stop %s", shellWord(c.Name)), run("docker cp -a %s %s", shellWord(c.Name+":"+webUIData), shellWord(dir))})
		return core.RemediationPlan{Before: []core.PlanNote{
			note("data_inside", "name", c.Name, "command", strings.Join(strings.Fields(copyOut), " "), "dir", dir, "path", webUIData),
		}}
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
		compose.last = fmt.Sprintf("docker exec %s python3 -c %s", shellWord(c.Name), shellQuote(newLogin))
		if isSet("WEBUI_SECRET_KEY") {
			after = []core.PlanNote{note("old_logins", "name", c.Name)} // without it, a new container signs with a new one
		}
	case "signup_open":
		plan.Variant = "open-webui-signup"
	case "no_key", "default_key":
		file := c.envFiles()[max(len(c.EnvFiles), 1)-1]
		plan.Variant, set = "litellm", settings{{"LITELLM_MASTER_KEY", "${LITELLM_MASTER_KEY:?}"}}
		byHand = []core.PlanNote{note("choose_key", "command", gatewayKey)}
		plan.After = []core.PlanNote{note("new_key", "name", c.Name, "file", file, "command", h.command([]step{run("grep ^LITELLM_MASTER_KEY= %s", shellWord(file))}))}
		compose.vars = []string{"LITELLM_MASTER_KEY=" + checkValue}
		if issues[0] == "default_key" && isSet("DATABASE_URL") && !slices.Contains(c.EnvNames, "LITELLM_SALT_KEY") {
			// Without a salt, LiteLLM has encrypted what is in its database with the old key.
			salt = "sk-1234"
			set, compose.vars = append(set, [2]string{"LITELLM_SALT_KEY", "${LITELLM_SALT_KEY:?}"}), append(compose.vars, "LITELLM_SALT_KEY="+checkValue)
		}
		if len(c.ComposeFiles) > 0 {
			compose.last = fmt.Sprintf("set -- \"$1\" %s %s %s\n%s", shellQuote(file), shellQuote(c.ComposeFiles[0]), shellQuote(salt), strings.TrimSpace(newKeyScript))
		}
		compose.undo = func(mark string) []step { return []step{script(oldKeyScript, mark, file)} }
	case "default_key_in_file":
		return core.RemediationPlan{Before: []core.PlanNote{note("key_in_file", "name", c.Name, "command", gatewayKey)}, After: after}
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
	if slices.Contains(issues, "signup_open") { // on its own, or once the login is on
		set, after = append(set, [2]string{"ENABLE_SIGNUP", "false"}), append(after, note("old_accounts", "name", c.Name))
	}
	if change == nil {
		change = set
	}
	if instead := compose.make(c, change); instead != nil {
		if slices.ContainsFunc(instead, func(n core.PlanNote) bool { return n.Code == "add_options" }) {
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

// webUIData is where Open WebUI keeps its chats and accounts.
const webUIData = "/app/backend/data"

// gatewayKey makes a key that LiteLLM takes.
const gatewayKey = "echo sk-$(openssl rand -hex 24)"

// newLogin is a program that gives the account of Open WebUI a password of its own while the login is off. Everybody
// is that account until then, with the password admin, which goes on working once the login is on.
//
//go:embed scripts/new-login.py
var newLogin string

// newKeyScript makes a key and writes it into the file that sets the variables of a Compose file. The old key stays
// there as a comment. oldKeyScript takes all of that back.
var (
	//go:embed scripts/new-key.sh
	newKeyScript string
	//go:embed scripts/old-key.sh
	oldKeyScript string
)

// settings are variables in the environment of a container: pairs of name and value.
type settings [][2]string

// checkValue is what variables of Compose files have while change-compose.sh reads the files. Their values come last.
const checkValue = "kyuu-check"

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
		files[len(files)-1].insert(newKey, "environment: {"+strings.Join(entries, ", ")+"}")
		return true
	}
	for _, s := range set {
		f, lines := into, []int(nil)
		for _, other := range files { // the last one decides
			var here []int
			for n, name := range other.names {
				if name == s[0] {
					here = append(here, n)
				}
			}
			if len(here) > 0 {
				f, lines = other, here
			}
		}
		entry := s[0] + ": " + yamlQuote(s[1])
		if f.keys["environment"].Kind == yaml.SequenceNode {
			entry = "- " + yamlText(s[0]+"="+s[1])
		}
		if len(lines) == 0 {
			f.insert(firstEntry("environment"), entry)
			continue
		}
		slices.Sort(lines)
		f.replace(lines[0], entry)
		for _, n := range lines[1:] {
			f.replace(n) // a list can have the same name twice
		}
	}
	return true
}

func (set settings) want(service string) []string {
	var out []string
	for _, s := range set {
		value := regexp.QuoteMeta(s[1])
		if strings.HasPrefix(s[1], "${") {
			value = checkValue
		}
		out = append(out, fmt.Sprintf("+^%s[|]environment[|]%s: %s$", regexp.QuoteMeta(service), s[0], value))
	}
	return out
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

func (o hostOnly) want(service string) []string {
	out := o.settings.want(service)
	for _, p := range o.ports {
		out = append(out, reads("-", service, "ports", fmt.Sprintf("- ((.*[|])?published: |([0-9.]+|[[].*):)?%d", p)))
	}
	return out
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
