package nday

import (
	"cmp"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// packageFormat returns how the packages of an operating system are versioned: "dpkg", "rpm" or "apk". It is ""
// for the ecosystems of programming languages.
func packageFormat(ecosystem string) string {
	system, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(ecosystem)), ":")
	switch system {
	case "debian", "ubuntu":
		return "dpkg"
	case "alpine":
		return "apk"
	case "rocky linux", "red hat", "almalinux", "centos", "fedora":
		return "rpm"
	}
	return ""
}

// CompareEcosystemVersions compares two package versions according to the package ecosystem and OSV range type.
// Returns -1 if a < b, 0 if a == b, and +1 if a > b.
func CompareEcosystemVersions(ecosystem, rangeType, a, b string) int {
	switch packageFormat(ecosystem) {
	case "dpkg":
		return CompareDpkgVersions(a, b)
	case "apk":
		return CompareApkVersions(a, b)
	case "rpm":
		return CompareRPMVersions(a, b)
	}
	if strings.EqualFold(strings.TrimSpace(ecosystem), "Packagist") {
		return CompareComposerVersions(a, b)
	}
	if strings.EqualFold(rangeType, "ECOSYSTEM") && (strings.Contains(a, "+deb") || strings.Contains(b, "+deb") || strings.Contains(a, "ubuntu") || strings.Contains(b, "ubuntu")) {
		return CompareDpkgVersions(a, b)
	}
	return CompareSemver(a, b)
}

var (
	composerPart = regexp.MustCompile(`[0-9]+|[a-z]+`)
	// composerStage has the parts of a version in letters, from the first release for tests to the patches of a finished
	// one. Any other word is older than all of them.
	composerStage = map[string]int{"dev": 1, "alpha": 2, "a": 2, "beta": 3, "b": 3, "rc": 4, "stable": 5, "patch": 6, "pl": 6, "p": 6}
)

// CompareComposerVersions compares versions the way Composer does: 2.4.6-beta1, 2.4.6, 2.4.6-p1, 2.4.7.
func CompareComposerVersions(a, b string) int {
	parts := func(v string) []string {
		v, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(v)), "+")
		return composerPart.FindAllString(strings.TrimPrefix(v, "v"), -1)
	}
	pa, pb := parts(a), parts(b)
	for i := range max(len(pa), len(pb)) {
		at := func(parts, other []string) string {
			switch {
			case i < len(parts):
				return parts[i]
			case isAllDigits(other[i]):
				return "0"
			}
			return "stable"
		}
		x, y := at(pa, pb), at(pb, pa)
		if isAllDigits(x) && isAllDigits(y) {
			if c := compareDecimalDigitStrings(x, y); c != 0 {
				return c
			}
			continue
		}
		stage := func(part string) int {
			if isAllDigits(part) {
				return composerStage["stable"]
			}
			return composerStage[part]
		}
		if c := cmp.Compare(stage(x), stage(y)); c != 0 {
			return c
		}
	}
	return 0
}

// CompareDpkgVersions implements Debian Policy Manual §5.6.12 version comparison
// (`[epoch:]upstream_version[-debian_revision]`), supporting tilde (`~`) pre-releases and distro security backports
// (e.g. `1:9.2p1-2+deb12u3` vs `1:9.2p1-2+deb12u2`, `1.22.1-9+deb12u1`, `5:27.3.1-1~ubuntu.24.04~noble`).
func CompareDpkgVersions(a, b string) int {
	epochA, upA, revA := splitDpkgEVR(strings.TrimSpace(a))
	epochB, upB, revB := splitDpkgEVR(strings.TrimSpace(b))

	if epochA != epochB {
		if epochA < epochB {
			return -1
		}
		return 1
	}
	if cmp := compareDpkgPart(upA, upB); cmp != 0 {
		return cmp
	}
	return compareDpkgPart(revA, revB)
}

func splitDpkgEVR(v string) (epoch int, upstream, revision string) {
	rest := v
	if colon := strings.IndexByte(rest, ':'); colon >= 0 {
		if ep, err := strconv.Atoi(rest[:colon]); err == nil && ep >= 0 {
			epoch = ep
			rest = rest[colon+1:]
		}
	}
	if dash := strings.LastIndexByte(rest, '-'); dash >= 0 {
		upstream = rest[:dash]
		revision = rest[dash+1:]
	} else {
		upstream = rest
		revision = ""
	}
	return epoch, upstream, revision
}

func compareDpkgPart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		// 1. Compare non-digit prefix character by character using Debian lexical rules.
		for (i < len(a) && !isASCIIDigit(a[i])) || (j < len(b) && !isASCIIDigit(b[j])) {
			var ca, cb byte
			if i < len(a) && !isASCIIDigit(a[i]) {
				ca = a[i]
				i++
			}
			if j < len(b) && !isASCIIDigit(b[j]) {
				cb = b[j]
				j++
			}
			oa, ob := dpkgCharWeight(ca), dpkgCharWeight(cb)
			if oa != ob {
				if oa < ob {
					return -1
				}
				return 1
			}
		}

		// 2. Compare contiguous digit runs numerically without integer overflow.
		startA := i
		for i < len(a) && isASCIIDigit(a[i]) {
			i++
		}
		startB := j
		for j < len(b) && isASCIIDigit(b[j]) {
			j++
		}
		if cmp := compareDecimalDigitStrings(a[startA:i], b[startB:j]); cmp != 0 {
			return cmp
		}
	}
	return 0
}

func dpkgCharWeight(c byte) int {
	switch {
	case c == '~':
		// Tilde sorts before everything, even end-of-part (0).
		return -1
	case c == 0:
		return 0
	case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
		return int(c)
	default:
		return int(c) + 256
	}
}

func compareDecimalDigitStrings(a, b string) int {
	ta := strings.TrimLeft(a, "0")
	tb := strings.TrimLeft(b, "0")
	if len(ta) != len(tb) {
		if len(ta) < len(tb) {
			return -1
		}
		return 1
	}
	if ta < tb {
		return -1
	}
	if ta > tb {
		return 1
	}
	return 0
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// CompareSemver compares two Semantic Versioning 2.0 (or Go/npm/Maven/PyPI dotted) versions.
// Optional leading "v"/"V" and "+build" metadata are normalized per SemVer 2.0.
func CompareSemver(a, b string) int {
	coreA, preA := splitSemver(a)
	coreB, preB := splitSemver(b)

	segsA := strings.Split(coreA, ".")
	segsB := strings.Split(coreB, ".")
	maxLen := len(segsA)
	if len(segsB) > maxLen {
		maxLen = len(segsB)
	}
	for i := 0; i < maxLen; i++ {
		sa := "0"
		if i < len(segsA) && segsA[i] != "" {
			sa = segsA[i]
		}
		sb := "0"
		if i < len(segsB) && segsB[i] != "" {
			sb = segsB[i]
		}
		if cmp := compareAlnumToken(sa, sb); cmp != 0 {
			return cmp
		}
	}

	// Pre-release has lower precedence than normal release (e.g. 1.0.0-rc.1 < 1.0.0).
	if preA == "" && preB == "" {
		return 0
	}
	if preA == "" {
		return 1
	}
	if preB == "" {
		return -1
	}

	pSegsA := strings.Split(preA, ".")
	pSegsB := strings.Split(preB, ".")
	minPre := len(pSegsA)
	if len(pSegsB) < minPre {
		minPre = len(pSegsB)
	}
	for i := 0; i < minPre; i++ {
		numA := isAllDigits(pSegsA[i])
		numB := isAllDigits(pSegsB[i])
		switch {
		case numA && numB:
			if cmp := compareDecimalDigitStrings(pSegsA[i], pSegsB[i]); cmp != 0 {
				return cmp
			}
		case numA != numB:
			// Numeric identifiers have lower precedence than non-numeric identifiers in SemVer 2.0.
			if numA {
				return -1
			}
			return 1
		default:
			if pSegsA[i] != pSegsB[i] {
				if pSegsA[i] < pSegsB[i] {
					return -1
				}
				return 1
			}
		}
	}
	if len(pSegsA) < len(pSegsB) {
		return -1
	}
	if len(pSegsA) > len(pSegsB) {
		return 1
	}
	return 0
}

func splitSemver(raw string) (coreVer, prerelease string) {
	s := strings.TrimSpace(raw)
	if s == "0" || s == "" {
		return "0.0.0", ""
	}
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && (isASCIIDigit(s[1]) || s[1] == '.') {
		s = s[1:]
	}
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus]
	}
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		return s[:dash], s[dash+1:]
	}
	return s, ""
}

func compareAlnumToken(a, b string) int {
	if isAllDigits(a) && isAllDigits(b) {
		return compareDecimalDigitStrings(a, b)
	}
	return compareDpkgPart(a, b)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIDigit(s[i]) {
			return false
		}
	}
	return true
}

// CompareApkVersions compares Alpine Linux apk versions (`1.2.3_alpha1-r0`, `1.2.3-r2`, `1.2.3_p1-r0`).
func CompareApkVersions(a, b string) int {
	baseA, sufRankA, sufNumA, revA := splitApkVersion(strings.TrimSpace(a))
	baseB, sufRankB, sufNumB, revB := splitApkVersion(strings.TrimSpace(b))

	if cmp := CompareSemver(baseA, baseB); cmp != 0 {
		return cmp
	}
	if sufRankA != sufRankB {
		if sufRankA < sufRankB {
			return -1
		}
		return 1
	}
	if cmp := compareDecimalDigitStrings(sufNumA, sufNumB); cmp != 0 {
		return cmp
	}
	return compareDecimalDigitStrings(revA, revB)
}

func splitApkVersion(v string) (base string, suffixRank int, suffixNum, rev string) {
	rev = "0"
	rest := v
	if idx := strings.LastIndex(rest, "-r"); idx >= 0 && isAllDigits(rest[idx+2:]) {
		rev = rest[idx+2:]
		rest = rest[:idx]
	}
	suffixRank = 0
	if uIdx := strings.IndexByte(rest, '_'); uIdx >= 0 {
		suf := rest[uIdx+1:]
		rest = rest[:uIdx]
		i := 0
		for i < len(suf) && isASCIILetter(suf[i]) {
			i++
		}
		tag := strings.ToLower(suf[:i])
		suffixNum = suf[i:]
		switch tag {
		case "alpha":
			suffixRank = -4
		case "beta":
			suffixRank = -3
		case "pre":
			suffixRank = -2
		case "rc":
			suffixRank = -1
		case "cvs", "svn", "git", "hg", "p":
			suffixRank = 1
		}
	}
	return rest, suffixRank, suffixNum, rev
}

// CompareRPMVersions compares RPM EVR strings (`[epoch:]version[-release]`) the way rpm does. A missing
// release on either side is not compared.
func CompareRPMVersions(a, b string) int {
	epochA, verA, relA := splitDpkgEVR(strings.TrimSpace(a))
	epochB, verB, relB := splitDpkgEVR(strings.TrimSpace(b))
	if epochA != epochB {
		return cmp.Compare(epochA, epochB)
	}
	if c := rpmVerCmp(verA, verB); c != 0 || relA == "" || relB == "" {
		return c
	}
	return rpmVerCmp(relA, relB)
}

// rpmVerCmp is rpmvercmp: runs of digits and of letters are compared in turn, everything between them
// only separates. "~" sorts before the end of a version, "^" after it.
func rpmVerCmp(a, b string) int {
	separator := func(r rune) bool {
		return r > unicode.MaxASCII || !isASCIIDigit(byte(r)) && !isASCIILetter(byte(r)) && r != '~' && r != '^'
	}
	for {
		a, b = strings.TrimLeftFunc(a, separator), strings.TrimLeftFunc(b, separator)
		if a == "" && b == "" {
			return 0
		}
		if ta, tb := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~"); ta || tb {
			if ta != tb {
				return cmp.Compare(btoi(tb), btoi(ta))
			}
			a, b = a[1:], b[1:]
			continue
		}
		if ca, cb := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^"); ca || cb {
			switch {
			case ca && cb:
				a, b = a[1:], b[1:]
				continue
			case a == "":
				return -1
			case b == "":
				return 1
			}
			return cmp.Compare(btoi(cb), btoi(ca))
		}
		if a == "" || b == "" {
			return cmp.Compare(len(a), len(b))
		}
		if isASCIIDigit(a[0]) != isASCIIDigit(b[0]) {
			return cmp.Compare(btoi(isASCIIDigit(a[0])), btoi(isASCIIDigit(b[0]))) // a number is newer than letters
		}
		kind := isASCIILetter
		if isASCIIDigit(a[0]) {
			kind = isASCIIDigit
		}
		var partA, partB string
		partA, a = leading(a, kind)
		partB, b = leading(b, kind)
		c := strings.Compare(partA, partB)
		if isASCIIDigit(partA[0]) {
			c = compareDecimalDigitStrings(partA, partB)
		}
		if c != 0 {
			return c
		}
	}
}

func leading(s string, kind func(byte) bool) (part, rest string) {
	i := 0
	for i < len(s) && kind(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
