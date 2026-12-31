package zerotrust

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// RuleZT02PrivateCache is a Memcached without a login that other machines in a private network reach. Websites keep the
// sessions of their visitors there. An open port to the internet is zt02.public_database.
const RuleZT02PrivateCache = "zt02.private_cache"

// Networks that only containers of the host itself are in.
var containerInterface = regexp.MustCompile(`^(docker|br-|podman|cni|virbr|lxc|lxd|incus|veth|flannel|cali|kube|vnet)`)

func evaluatePrivateCache(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	for _, s := range collectClassifiedSockets(eval) {
		if s.svc.Slug != "memcached" || s.guess || s.decoy || s.reachability.Level != core.ReachInternalOnly || slices.Contains(s.reachability.Sources, "tunnel") {
			continue
		}
		if asks, _ := (exposure{serviceBehind: s.serviceBehind, sockets: []socketCandidate{s}}).login(); asks || amongContainers(eval, s) {
			continue
		}
		findings = append(findings, listeningFinding(s, RuleZT02PrivateCache, core.RiskMedium, core.ImpactDataExposure, now))
	}
	return findings, nil
}

// amongContainers reports whether a socket is on an address that the host has in a network of its containers.
func amongContainers(eval core.EvalContext, s socketCandidate) bool {
	if containerInterface.MatchString(s.iface) {
		return true
	}
	bind, err := netip.ParseAddr(strings.Trim(s.bindAddress, "[]"))
	if err != nil {
		return false
	}
	for _, f := range eval.TargetFacts(s.targetID, "host.network") {
		for _, a := range strSliceVal(f.Data, "addresses") {
			name, prefix, _ := strings.Cut(a, " ")
			if p, err := netip.ParsePrefix(prefix); err == nil && p.Addr() == bind && containerInterface.MatchString(name) {
				return true
			}
		}
	}
	return false
}
