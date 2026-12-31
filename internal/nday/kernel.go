package nday

import (
	"cmp"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// kernel is the Linux kernel that a host runs. Every version of it is a package of its own, and the old ones stay
// installed: only the one that was started counts.
type kernel struct {
	image installedPackage
	// updates are the packages that bring a new version, and held those of them that the administrator excluded.
	updates []string
	held    []string
	// installed are the versions of the same kernel on the host.
	installed []string
}

var (
	kernelSource = regexp.MustCompile(`^(linux(-(signed|meta))?(-(aws|azure|gcp|gke|gkeop|ibm|intel|kvm|oracle|oem|raspi|lowlatency|nvidia|realtime|riscv|fips|hwe|xilinx|amd64|arm64)\b.*)?|kernel(-rt)?)$`)
	// kernelVersion matches the version in the name of a package of Debian or Ubuntu: linux-image-6.8.0-45-generic.
	kernelVersion = regexp.MustCompile(`-\d+\.\d+\.\d+[-+]`)
	// kernelSeries matches the end of a source package that Ubuntu replaces by the one of the next series:
	// linux-aws-6.8 follows linux-aws-6.5.
	kernelSeries = regexp.MustCompile(`-\d+\.\d+$`)
)

// ofKernel reports whether p was built from the source of the kernel. Its headers, tools and libraries carry the
// version of the kernel, and none of its holes.
func (p Package) ofKernel() bool { return p.Source != "" && kernelSource.MatchString(p.Source) }

// runningKernel returns the kernel with the release that uname prints, or nil when no package of the host has it.
func runningKernel(pkgs []installedPackage, release string) *kernel {
	var k *kernel
	for _, p := range pkgs {
		if release != "" && (strings.HasPrefix(p.Name, "linux-image-") && strings.HasSuffix(p.Name, release) ||
			strings.HasPrefix(p.Name, "kernel") && strings.HasSuffix(p.Name, "-core") && strings.HasPrefix(release, p.Version)) {
			k = &kernel{image: p}
			break
		}
	}
	if k == nil {
		return nil
	}
	image := &k.image
	rpm := packageFormat(image.Ecosystem) == "rpm"
	for _, p := range pkgs {
		if rpm && p.Source == image.Source && p.SourceVersion == image.SourceVersion ||
			!rpm && family(p.Source) == family(image.Source) && !kernelVersion.MatchString(p.Name) &&
				(strings.HasPrefix(p.Source, "linux-meta") || strings.HasPrefix(p.Name, "linux-image-") || strings.HasPrefix(p.Name, "linux-headers-")) {
			k.updates = append(k.updates, p.Name)
			if p.held() {
				k.held = append(k.held, p.Name)
			}
		}
		if p.Name == image.Name || !rpm && strings.HasPrefix(p.Name, "linux-image-") && kernelVersion.MatchString(p.Name) && family(p.Source) == family(image.Source) {
			k.installed = append(k.installed, p.Version)
		}
	}
	slices.Sort(k.updates)
	if !rpm {
		// The signed image has a source package of its own. Advisories name the one that it was signed for.
		image.Source, image.SourceVersion = flavour(image.Source), ""
	}
	return k
}

// flavour returns the source package that the packages of a kernel of Debian or Ubuntu belong to: linux-aws for
// linux-signed-aws and linux-meta-aws, linux for linux-signed-amd64.
func flavour(source string) string {
	for _, part := range []string{"-signed", "-meta", "-amd64", "-arm64"} {
		source = strings.Replace(source, part, "", 1)
	}
	return source
}

// family returns the name that all series of a kernel share.
func family(source string) string { return kernelSeries.ReplaceAllString(flavour(source), "") }

// fixedInNextSeries returns the version that ends the hole v in a kernel whose series ended before it was fixed there,
// or "". The update of such a kernel installs the next series.
func (p Package) fixedInNextSeries(v osvVulnerability) string {
	if !kernelSeries.MatchString(p.Source) || !p.ofKernel() {
		return ""
	}
	fixed := ""
	for _, a := range v.Affected {
		fix := a.firstFix()
		if ecosystemsMatch(a.Package.Ecosystem, p.Ecosystem) && fix != "" && kernelSeries.MatchString(a.Package.Name) && family(a.Package.Name) == family(p.Source) &&
			CompareEcosystemVersions(p.Ecosystem, "ECOSYSTEM", fix, cmp.Or(fixed, p.Version)) > 0 {
			fixed = fix
		}
	}
	return fixed
}

// describe adds what the update of a kernel depends on: the release that runs, and whether the fixed version waits for
// a restart of the host.
func (k *kernel) describe(ev map[string]any, fixed string) {
	ev["kernel"] = true
	for _, v := range k.installed {
		if fixed != "" && CompareEcosystemVersions(k.image.Ecosystem, "ECOSYSTEM", v, fixed) >= 0 {
			ev["waits_for_restart"] = v
		}
	}
}

var (
	// everyHost matches the summaries of holes in the parts of the kernel that get the packets of strangers on every host
	// with an open port.
	everyHost = regexp.MustCompile(`^(ipv4|ipv6|tcp|udp|icmp|icmpv6|inet|ip|netfilter: nf_conntrack)\b[^:]*:`)
	// setUp matches those that only concern hosts whose owner has set something up, like a tunnel.
	setUp    = regexp.MustCompile(`(?i)\b((ip6?_?|nv)?gre\w*|\w*(vti|tunnel|tnl|ipcomp)\w*|sit|esp[46]?|ah[46]?|seg6\w*|rpl|ioam6?|ip6?mr|l2tp|multicast)\b`)
	overIPv6 = regexp.MustCompile(`(?i)ipv6|\bip6`)
)

// kernelServers are the parts of the kernel that listen themselves, and their ports.
var kernelServers = []struct {
	part string
	port int
}{{"ksmbd:", 445}, {"smb: server:", 445}, {"nfsd:", 2049}}

// fromAfar reports whether everybody who can send packets to a host can use the hole.
func (s cveScore) fromAfar() bool {
	return strings.Contains(s.Vector, "/AV:N/") && strings.Contains(s.Vector, "/PR:N/UI:N/")
}

// server returns the port of the server in the kernel that has the hole.
func (s cveScore) server() (port int, ok bool) {
	for _, server := range kernelServers {
		if strings.HasPrefix(strings.ToLower(s.Summary), server.part) {
			return server.port, true
		}
	}
	return 0, false
}

// everyHost reports whether every host uses the part of the kernel with the hole.
func (s cveScore) everyHost() bool {
	return everyHost.MatchString(s.Summary) && !setUp.MatchString(s.Summary)
}

// waysToKernel returns how attackers reach a hole in the kernel of the host, and unsure when nobody can tell whether the
// host uses the part of the kernel with the hole. Most holes need an account on the host, which is what local says.
func (p *program) waysToKernel(db *IntelDB, eval core.EvalContext, local core.Reachability) func(core.VulnIntel) (at core.Reachability, unsure bool) {
	best := func(match func(core.Fact) bool) core.Reachability {
		out := local
		for _, f := range eval.TargetFacts(p.targetID, collectors.FactHostSocket) {
			if match(f) {
				if at := ClassifySocketReachability(p.targetID, f, eval); isHigherReachability(at, out) {
					out = at
				}
			}
		}
		return out
	}
	open := best(func(core.Fact) bool { return true })
	open6 := best(func(f core.Fact) bool { return strings.ContainsAny(core.SocketAddress(f.Data), ":*") })
	used6, public6 := usesIPv6(eval.TargetFacts(p.targetID, collectors.FactHostNetwork))

	return func(v core.VulnIntel) (core.Reachability, bool) {
		s := db.score(holeID(v))
		if !s.fromAfar() {
			return local, false
		}
		if port, ok := s.server(); ok {
			at := best(func(f core.Fact) bool {
				return intVal(f.Data["port"]) == port && !strings.HasPrefix(strVal(f.Data["process"]), "smbd")
			})
			return at, at.Level == local.Level
		}
		switch {
		case !s.everyHost():
			return local, true
		case !overIPv6.MatchString(s.Summary):
			return open, false
		case !used6:
			return local, true
		case !public6 && open6.IsPublic():
			// The port is open to the internet, and only neighbours in the same network can send it IPv6.
			return core.Reachability{Level: core.ReachInternalOnly, Sources: append([]string{"host_network"}, open6.Sources...), Detail: "no public IPv6 address"}, false
		}
		return open6, false
	}
}

// usesIPv6 reports whether a host has IPv6 addresses that others can send to, and one that the whole internet can. Both
// are true when the audit did not read its addresses.
func usesIPv6(network []core.Fact) (used, public bool) {
	read := false
	for _, f := range network {
		for _, a := range strSliceVal(f.Data["addresses"]) {
			prefix, err := netip.ParsePrefix(a[strings.LastIndex(a, " ")+1:])
			if err != nil {
				continue
			}
			read = true
			if ip := prefix.Addr(); ip.Is6() && !ip.IsLoopback() {
				used = true
				public = public || ip.IsGlobalUnicast() && !ip.IsPrivate()
			}
		}
	}
	return used || !read, public || !read
}
