package nday

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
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
