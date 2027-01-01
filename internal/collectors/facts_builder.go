package collectors

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Canonical Fact.Kind constants shared across KYUU collectors and detection modules.
const (
	FactHostMeta         = "host.meta"
	FactHostUser         = "host.user"
	FactHostAuthKey      = "host.authorized_key"
	FactHostSudoer       = "host.sudoer"
	FactHostPackage      = "host.package"
	FactHostSocket       = "host.socket"
	FactHostTunnel       = "host.tunnel"
	FactHostProxyRoute   = "host.proxy_route"
	FactContainerRuntime = "container.runtime"
	FactRepoDependency   = "repo.dependency"
	FactSecretMetadata   = "secret.metadata"
	FactExternalExposure = "external.exposure"
	FactHostFirewall     = "host.firewall"
	FactHostSSHD         = "host.sshd"
	FactHostNetwork      = "host.network"
	FactHostServices     = "host.services"
	FactHostFail2ban     = "host.fail2ban" // what it watches, and the addresses that it never blocks
)

func stampFact(f core.Fact, collectedAt time.Time) core.Fact {
	if !collectedAt.IsZero() {
		f.CollectedAt = collectedAt.UTC()
	}
	return f
}

func buildHostMetaFact(collector, targetID, hostname, publicIP, osID, osVersion, ecosystem string, historyDays *int, earliest string, collectedAt time.Time) core.Fact {
	if hostname == "" {
		hostname = targetID
	}
	if ecosystem == "" {
		ecosystem = CanonicalEcosystem(osID, osVersion)
	}
	var histVal any
	if historyDays != nil {
		histVal = *historyDays
	}
	data := map[string]any{
		"host_id":              targetID,
		"hostname":             hostname,
		"public_ip":            publicIP,
		"os_id":                osID,
		"os_version":           osVersion,
		"ecosystem":            ecosystem,
		"login_history_days":   histVal,
		"earliest_observed_at": earliest,
	}
	return stampFact(core.NewFact(collector, targetID, FactHostMeta, targetID, data), collectedAt)
}

func buildHostUserFact(collector, targetID string, username string, uid, gid int, home, shell string, groups []string, interactive, forcedOnly bool, lastLoginAt any, inactiveDays, historyDays *int, collectedAt time.Time) core.Fact {
	if groups == nil {
		groups = []string{}
	}
	var inactVal any
	if inactiveDays != nil {
		inactVal = *inactiveDays
	}
	var histVal any
	if historyDays != nil {
		histVal = *historyDays
	}
	data := map[string]any{
		"username":            username,
		"uid":                 uid,
		"gid":                 gid,
		"home":                home,
		"shell":               shell,
		"groups":              groups,
		"interactive_shell":   interactive,
		"forced_command_only": forcedOnly,
		"last_login_at":       lastLoginAt,
		"inactive_days":       inactVal,
		"history_days":        histVal,
	}
	return stampFact(core.NewFact(collector, targetID, FactHostUser, username, data), collectedAt)
}

func buildAuthorizedKeyFact(collector, targetID string, k AuthorizedKeyEntry, collectedAt time.Time) core.Fact {
	key := fmt.Sprintf("%s:%s:%s", k.Username, k.Path, k.Fingerprint)
	data := map[string]any{
		"username":       k.Username,
		"path":           k.Path,
		"key_type":       k.KeyType,
		"public_key":     k.PublicKey,
		"fingerprint":    k.Fingerprint,
		"comment":        k.Comment,
		"forced_command": k.ForcedCommand,
	}
	for name, v := range map[string]string{"expiry_time": k.ExpiryTime, "file_attributes": k.Attributes, "dir_attributes": k.DirAttributes} {
		if v != "" {
			data[name] = v
		}
	}
	return stampFact(core.NewFact(collector, targetID, FactHostAuthKey, key, data), collectedAt)
}

func buildSudoerFact(collector, targetID string, idx int, s SudoerEntry, collectedAt time.Time) core.Fact {
	cmds := s.Commands
	if cmds == nil {
		cmds = []string{}
	}
	key := fmt.Sprintf("%s:%s:%d", s.File, s.Principal, idx)
	data := map[string]any{
		"file":      s.File,
		"principal": s.Principal,
		"nopasswd":  s.NoPasswd,
		"commands":  cmds,
	}
	return stampFact(core.NewFact(collector, targetID, FactHostSudoer, key, data), collectedAt)
}

func buildPackageFact(collector, targetID string, p PackageEntry, collectedAt time.Time) core.Fact {
	src := p.Source
	if src == "" {
		src = p.Name
	}
	var portVal any
	if p.ListeningPort > 0 {
		portVal = p.ListeningPort
	}
	key := fmt.Sprintf("%s:%s:%s", p.Manager, p.Name, p.Version)
	data := map[string]any{
		"name":           p.Name,
		"source":         src,
		"version":        p.Version,
		"ecosystem":      p.Ecosystem,
		"manager":        p.Manager,
		"running":        p.Running,
		"listening_port": portVal,
	}
	for k, v := range map[string]string{"source_version": p.SourceVersion, "module": p.Module, "offered": p.Offered} {
		if v != "" {
			data[k] = v
		}
	}
	for k, v := range map[string]bool{"held": p.Held, "third_party": p.ThirdParty} {
		if v {
			data[k] = true
		}
	}
	if len(p.Services) > 0 {
		data["services"] = p.Services
	}
	return stampFact(core.NewFact(collector, targetID, FactHostPackage, key, data), collectedAt)
}

func buildSocketFact(collector, targetID string, s SocketEntry, collectedAt time.Time) core.Fact {
	proto := s.Proto
	if proto == "" {
		proto = "tcp"
	}
	key := fmt.Sprintf("%s:%s:%d:%s", proto, s.BindAddress, s.Port, s.Process)
	data := map[string]any{
		"proto":             proto,
		"bind_address":      s.BindAddress,
		"interface":         s.Interface,
		"port":              s.Port,
		"process":           s.Process,
		"service":           s.Service,
		"package":           s.Package,
		"version":           s.Version,
		"auth_enabled":      s.AuthEnabled,
		"has_auth_info":     s.HasAuthInfo,
		"tunnel":            s.Tunnel,
		"firewall_allowed":  s.FirewallAllowed,
		"external_verified": s.ExternalVerified,
	}
	for k, v := range map[string]string{
		"unit": s.Unit, "socket_unit": s.SocketUnit, "exe": s.Exe, "config_path": s.ConfigPath, "container": s.Container,
		"firewall_rule": s.FirewallRule, "dnat": s.DNAT,
	} {
		if v != "" {
			data[k] = v
		}
	}
	if s.Published {
		data["published"] = true
	}
	if s.ContainerPort > 0 {
		data["container_port"] = s.ContainerPort
	}
	if s.ServiceGuess {
		data["service_guess"] = true
	}
	if s.BehindNAT {
		data[core.SocketBehindNAT] = true
	}
	if s.PrivateClosed {
		data["private_closed"] = true
	}
	if len(s.FirewallLimited) > 0 {
		data["firewall_limited_to"] = s.FirewallLimited
	}
	if len(s.FirewallSpecs) > 0 {
		data["firewall_specs"] = s.FirewallSpecs
	}
	if len(s.Clients) > 0 {
		clients := make([]string, 0, len(s.Clients))
		for _, c := range s.Clients {
			peer := c.Peer
			if c.Local != "" {
				peer += " via " + c.Local
			}
			clients = append(clients, peer)
		}
		data["clients"] = clients
	}
	if s.ClientsRead {
		data["clients_read"] = true
	}
	return stampFact(core.NewFact(collector, targetID, FactHostSocket, key, data), collectedAt)
}

func buildTunnelFact(collector, targetID string, t TunnelEntry, collectedAt time.Time) core.Fact {
	addrs := t.Addresses
	if addrs == nil {
		addrs = []string{}
	}
	key := fmt.Sprintf("%s:%s:%s", t.Kind, t.Interface, t.Upstream)
	data := map[string]any{
		"kind":      t.Kind,
		"interface": t.Interface,
		"addresses": addrs,
		"process":   t.Process,
		"upstream":  t.Upstream,
		"hostname":  t.Hostname,
		"active":    t.Active,
	}
	return stampFact(core.NewFact(collector, targetID, FactHostTunnel, key, data), collectedAt)
}

func buildProxyRouteFact(collector, targetID string, idx int, r ProxyRouteEntry, collectedAt time.Time) core.Fact {
	eps := r.Entrypoints
	if eps == nil {
		eps = []string{}
	}
	key := fmt.Sprintf("%s:%s:%s:%s:%s:%d", r.ProxyKind, r.ConfigPath, r.Host, r.Path, r.Upstream, idx)
	data := map[string]any{
		"proxy_kind":  r.ProxyKind,
		"config_path": r.ConfigPath,
		"host":        r.Host,
		"listen":      r.Listen,
		"path":        r.Path,
		"entrypoints": eps,
		"upstream":    r.Upstream,
		"public":      r.Public,
	}
	return stampFact(core.NewFact(collector, targetID, FactHostProxyRoute, key, data), collectedAt)
}

func buildContainerRuntimeFact(collector, targetID string, c ContainerRuntimeEntry, collectedAt time.Time) core.Fact {
	mounts := c.SensitiveHostMounts
	if mounts == nil {
		mounts = []string{}
	}
	caps := c.DangerousCaps
	if caps == nil {
		caps = []string{}
	}
	ports := c.Ports
	if ports == nil {
		ports = []string{}
	}
	data := map[string]any{
		"name":                  c.Name,
		"image":                 c.Image,
		"compose_path":          c.ComposePath,
		"user":                  c.User,
		"running_as_root":       c.RunningAsRoot,
		"privileged":            c.Privileged,
		"docker_sock_mounted":   c.DockerSockMounted,
		"sensitive_host_mounts": mounts,
		"dangerous_caps":        caps,
		"ports":                 ports,
	}
	if c.Platform != "" {
		data["paas_platform"] = c.Platform
	}
	if c.NetworkMode != "" {
		data["network_mode"] = c.NetworkMode
	}
	if c.PIDMode != "" {
		data["pid_mode"] = c.PIDMode
	}
	if c.Confined {
		data["confined"] = true
	}
	if c.AutoRemove {
		data["auto_remove"] = true
	}
	if c.AIConfig != nil {
		cfg := make(map[string]any, len(c.AIConfig))
		for k, v := range c.AIConfig {
			cfg[k] = v
		}
		data["ai_config"] = cfg
		data["ai_env_complete"] = c.AIEnvComplete
	}
	for k, v := range map[string]string{
		"engine": c.Engine, "container_id": c.ID, "compose_project": c.ComposeProject, "compose_service": c.ComposeService, "compose_dir": c.ComposeDir,
		"service_unit": c.ServiceUnit, "service_file": c.ServiceFile, "ai_settings_file": c.AISettingsFile,
	} {
		if v != "" {
			data[k] = v
		}
	}
	for k, v := range map[string][]string{
		"read_only_mounts": c.ReadOnlyMounts, "writable_mounts": c.WritableMounts, "mount_points": c.MountPoints, "compose_files": c.ComposeFiles, "compose_env_files": c.EnvFiles,
		"compose_unset": c.ComposeUnset, "uses": c.Uses, "env_names": c.EnvNames, "settings": c.Settings, "flags": c.Flags,
		"addresses": c.Addresses,
	} {
		if len(v) > 0 {
			data[k] = v
		}
	}
	if len(c.KnownValues) > 0 {
		data["known_value_names"] = c.KnownValues
	}
	if len(c.UIDs) > 0 {
		data["uids"] = c.UIDs
	}
	if len(c.ComposeLines) > 0 {
		lines := make([]string, 0, len(c.ComposeLines))
		for _, l := range c.ComposeLines {
			lines = append(lines, fmt.Sprintf("%s:%d:%s", l.File, l.Line, l.Text))
		}
		data["compose_lines"] = lines
	}
	return stampFact(core.NewFact(collector, targetID, FactContainerRuntime, c.Name, data), collectedAt)
}

func buildRepoDependencyFact(collector, targetID string, d DependencyEntry, collectedAt time.Time) core.Fact {
	scope := d.Scope
	if scope == "" {
		scope = "repo"
	}
	key := fmt.Sprintf("%s:%s@%s", d.ManifestPath, d.Package, d.Version)
	data := map[string]any{
		"manifest_path": d.ManifestPath,
		"ecosystem":     d.Ecosystem,
		"scope":         scope,
		"package":       d.Package,
		"version":       d.Version,
	}
	maps.Copy(data, d.Installation())
	return stampFact(core.NewFact(collector, targetID, FactRepoDependency, key, data), collectedAt)
}

func buildSecretMetadataFact(collector, targetID, location string, line int, keyName, secretKind, scope, valueSHA256 string, ageDays int, collectedAt time.Time) core.Fact {
	if scope == "" {
		scope = "host"
	}
	// Never emit raw values — valueSHA256 must be a hex SHA-256 digest.
	cleanHash := strings.ToLower(strings.TrimSpace(valueSHA256))
	key := fmt.Sprintf("%s:%d:%s", location, line, keyName)
	data := map[string]any{
		"location":           location,
		"line":               line,
		"key_name":           keyName,
		"secret_kind":        secretKind,
		"scope":              scope,
		"value_sha256":       cleanHash,
		"estimated_age_days": ageDays,
	}
	return stampFact(core.NewFact(collector, targetID, FactSecretMetadata, key, data), collectedAt)
}

func buildExternalExposureFact(collector, targetID, publicIP, source string, openPorts []int, verifiedAt string, collectedAt time.Time) core.Fact {
	if openPorts == nil {
		openPorts = []int{}
	}
	key := fmt.Sprintf("%s:%s", source, publicIP)
	data := map[string]any{
		"public_ip":   publicIP,
		"source":      source,
		"open_ports":  openPorts,
		"verified_at": verifiedAt,
	}
	return stampFact(core.NewFact(collector, targetID, FactExternalExposure, key, data), collectedAt)
}

// buildLiveFacts turns the sections of the running system other than sockets, containers and tunnels
// into facts, and marks on meta how much is known about the packages and what could not be read.
func buildLiveFacts(collector, targetID string, live *liveSections, meta *core.Fact, collectedAt time.Time) []core.Fact {
	stamp := func(kind string, data map[string]any) core.Fact {
		return stampFact(core.NewFact(collector, targetID, kind, targetID, data), collectedAt)
	}
	out := []core.Fact{stamp(FactHostFirewall, buildFirewallFactData(live.Firewall, live.firewallUnread()))}
	if live.SSHD != nil {
		out = append(out, stamp(FactHostSSHD, live.SSHD.data()))
	}
	if len(live.Network.Interfaces) > 0 {
		var addrs []string
		for _, i := range live.Network.Interfaces {
			for _, p := range i.Prefixes {
				addrs = append(addrs, i.Name+" "+p.String())
			}
		}
		data := map[string]any{"addresses": addrs, "uplinks": live.Network.Uplinks}
		for k, v := range map[string]string{"login_address": live.Network.Login, "address": live.Network.Address} {
			if v != "" {
				data[k] = v
			}
		}
		out = append(out, stamp(FactHostNetwork, data))
	}
	if live.Services.Read {
		data := map[string]any{"init": live.Services.Init, "paths": live.Services.Paths}
		if len(live.Services.Tools) > 0 {
			data["tools"] = live.Services.Tools
		}
		if live.ProgramsRead {
			data["programs_read"] = true
		}
		if live.SudoersDir {
			data["sudoers_dir"] = true
		}
		out = append(out, stamp(FactHostServices, data))
	}
	if len(live.Jails) > 0 {
		out = append(out, stamp(FactHostFail2ban, map[string]any{"jails": live.Jails, "ignore": live.Ignored}))
	}
	out = append(out, live.webServerFacts(collector, targetID, collectedAt)...)
	out = append(out, live.shopFacts(collector, targetID, collectedAt)...)
	if live.Kernel != "" {
		meta.Data["kernel"] = live.Kernel
	}
	if live.DecoyLogs {
		meta.Data[core.HostMetaDecoyLogs] = true
	}
	if live.Loaded != nil {
		meta.Data["package_services_read"] = true
	}
	if !live.Updates.Lists.IsZero() {
		meta.Data["package_lists_at"] = live.Updates.Lists.Format(time.RFC3339)
	}
	if len(live.Unread) > 0 {
		meta.Data[core.HostMetaUnread] = summarizeUnread(live.Unread)
		if slices.ContainsFunc(live.Unread, func(u UnreadItem) bool { return u.What == allAppFiles }) {
			meta.Data[core.HostMetaFilesUncollected] = true
		}
		var gone []string
		for _, u := range live.Unread {
			if u.Reason == noDrive {
				gone = appendUniqueString(gone, u.What)
			}
		}
		if gone != nil {
			meta.Data[core.HostMetaDrivesGone] = gone
		}
	}
	meta.ContentHash = core.ComputeContentHash(meta.Kind, meta.Key, meta.Data)
	return out
}
