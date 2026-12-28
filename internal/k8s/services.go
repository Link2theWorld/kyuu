package k8s

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// service is a Kubernetes service that is reached from outside the cluster. The names are those of the facts and of the
// evidence, only that the facts call the service name.
type service struct {
	Cluster    string `json:"cluster"`
	Version    string `json:"cluster_version,omitempty"`
	ClusterUID string `json:"cluster_uid,omitempty"`
	Namespace  string `json:"namespace"`
	Name       string `json:"service"`

	Type        string   `json:"service_type"`
	Ports       []int    `json:"ports"`
	Protocols   []string `json:"protocols,omitempty"` // of each port: "tcp", "udp" or "sctp"
	NodePorts   []int    `json:"node_ports"`          // of each port, or 0
	ExternalIPs []string `json:"external_ips,omitempty"`
	Addresses   []string `json:"load_balancer_addrs,omitempty"`
	Sources     []string `json:"source_ranges,omitempty"` // the only ones that a load balancer lets in

	// Settings that the cluster drops when the service is only for the inside.
	TrafficPolicy string `json:"external_traffic_policy,omitempty"`
	HealthPort    int    `json:"health_check_node_port,omitempty"`
	Class         string `json:"load_balancer_class,omitempty"`
	NoNodePorts   bool   `json:"without_node_ports,omitempty"`

	InstalledBy   string `json:"installed_by,omitempty"`
	InstalledFrom string `json:"installed_from,omitempty"`
}

var tailnet = netip.MustParsePrefix("100.64.0.0/10")

// public reports whether anybody may reach the service, as far as the cluster can tell.
func (s service) public() bool {
	inside := func(addrs []string) bool {
		return !slices.ContainsFunc(addrs, func(a string) bool {
			ip, err := netip.ParseAddr(a)
			return err != nil || !ip.IsPrivate() && !tailnet.Contains(ip)
		})
	}
	switch s.Type {
	case "NodePort":
		return true
	case "LoadBalancer":
		if len(s.Addresses) == 0 && s.NoNodePorts {
			break // nothing outside the cluster leads to it
		}
		narrow := len(s.Sources) > 0 && !slices.ContainsFunc(s.Sources, func(r string) bool { return strings.HasSuffix(r, "/0") })
		if !narrow && (len(s.Addresses) == 0 || !inside(s.Addresses)) {
			return true
		}
	}
	return !inside(s.ExternalIPs)
}

func evaluateExposedMgmtServices(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	for _, fact := range eval.FactsOfKind(FactKindK8sService) {
		var s service
		if err := convert(fact.Data, &s); err != nil {
			return nil, err
		}
		s.Cluster, s.Namespace, s.Name = cmp.Or(s.Cluster, "k3s-default"), defaultNamespace(s.Namespace), strVal(fact.Data, "name")
		if isolated, _ := boolVal(fact.Data, "tunnel_isolated"); isolated || s.Name == "" || !s.public() {
			continue
		}
		svc, label, ok := k8sMgmtService(s.Name, s.Ports, s.Protocols)
		if !ok {
			continue
		}
		severity := svc.Risk(svc.AsksLogin(""), false)
		if svc.Kind == core.ServiceSSH { // of a program in a pod, such as a Git server
			severity = core.RiskLow
		}
		f := core.Finding{
			RuleID:   RuleK8sExposedMgmtService,
			Module:   ModuleK8sZeroTrust,
			Title:    fmt.Sprintf("K8s %s exposes %s · %s/%s", s.Type, label, s.Namespace, s.Name),
			Severity: severity,
			Impact:   svc.EffectiveImpact(),
			Asset: core.Asset{
				Type:     "k8s_service",
				ID:       fmt.Sprintf("k8s:%s:%s:svc:%s", s.Cluster, s.Namespace, s.Name),
				Name:     s.Name,
				Host:     fact.TargetID,
				Location: s.Namespace + "/" + s.Name,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"k8s_service"}},
			Remediation:  core.RemediationPlan{TemplateID: TemplateK8sIsolateMgmtService},
			Explanation:  fmt.Sprintf("The Kubernetes service %s/%s of the type %s lets %s be reached from outside the cluster.", s.Namespace, s.Name, s.Type, label),
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		var evidence map[string]any
		if err := convert(s, &evidence); err != nil {
			return nil, err
		}
		evidence["zt_law"] = string(core.LawZT02)
		f.SetEvidence(evidence)
		f.EnsureFingerprint(s.Cluster + ":" + s.Namespace + ":" + s.Name + ":" + s.Type)
		findings = append(findings, f)
	}
	sortFindings(findings)
	return findings, nil
}

// k8sMgmtService names the service behind a Kubernetes service that strangers have no business with, by a port or by
// what the service is called.
func k8sMgmtService(name string, ports []int, protocols []string) (svc core.Service, label string, ok bool) {
	proto := func(i int) string {
		if i < len(protocols) {
			return protocols[i]
		}
		return "tcp"
	}
	for i, p := range ports {
		if svc, _, ok = core.FindService(core.Listener{Proto: proto(i), Port: p}); ok && (svc.Kind == core.ServiceSSH || svc.ForOwner(proto(i), p, p)) {
			name := svc.Display
			if svc.Kind == core.ServiceSSH { // whatever program of a pod speaks it
				name = "SSH"
			}
			return svc, fmt.Sprintf("%s (%d)", name, p), true
		}
	}
	svc, ok = core.ServiceInName(name)
	forOwner := len(ports) == 0
	for i, p := range ports {
		forOwner = forOwner || svc.ForOwner(proto(i), p, p) // and not the website of a Git server
	}
	// docker in a name says how something was built.
	return svc, svc.Display, ok && forOwner && svc.Kind != core.ServiceWeb && svc.Kind != core.ServiceSSH && svc.Slug != "docker-api"
}

// writeCloseService leaves a service to the programs in the cluster.
func writeCloseService(f core.Finding) core.RemediationPlan {
	var s service
	if err := convert(f.Evidence, &s); err != nil {
		return core.RemediationPlan{}
	}
	if s.InstalledBy != "" {
		return core.RemediationPlan{Before: []core.PlanNote{
			remediation.Note("k8s_change", "name", s.Name, "options", "type: ClusterIP"),
			remediation.Note("k8s_installed", "name", s.Name, "tool", s.InstalledBy, "source", s.InstalledFrom),
		}}
	}
	plan := core.RemediationPlan{
		Variant: s.Type,
		Before: []core.PlanNote{
			where(s.Cluster, s.ClusterUID),
			remediation.Note("k8s_service_closed", "cluster", s.Cluster, "name", s.Name),
		},
	}
	if s.Type == "LoadBalancer" && len(s.Addresses) > 0 {
		plan.Before = append(plan.Before, remediation.Note("k8s_address_lost", "address", strings.Join(s.Addresses, ", ")))
	}
	kubectl := "kubectl -n " + remediation.Quote(s.Namespace)
	spec := map[string]any{"type": "ClusterIP"}
	back := []map[string]any{{"op": "replace", "path": "/spec/type", "value": s.Type}}
	add := func(path string, value any) {
		back = append(back, map[string]any{"op": "add", "path": "/spec/" + path, "value": value})
	}
	if len(s.ExternalIPs) > 0 {
		spec["externalIPs"] = nil
		add("externalIPs", s.ExternalIPs)
	}
	for i, p := range s.NodePorts {
		if p > 0 {
			add(fmt.Sprintf("ports/%d/nodePort", i), p)
		}
	}
	if s.TrafficPolicy == "Local" {
		add("externalTrafficPolicy", s.TrafficPolicy)
	}
	if s.HealthPort > 0 {
		add("healthCheckNodePort", s.HealthPort)
	}
	if len(s.Sources) > 0 { // the cluster refuses them at any other type
		spec["loadBalancerSourceRanges"] = nil
		add("loadBalancerSourceRanges", s.Sources)
	}
	if s.Class != "" {
		add("loadBalancerClass", s.Class)
	}
	if s.NoNodePorts {
		add("allocateLoadBalancerNodePorts", false)
	}
	patch, _ := json.Marshal(map[string]any{"spec": spec})
	undo, _ := json.Marshal(back)
	plan.Commands = inCluster(s.ClusterUID, kubectl+" patch service "+remediation.Quote(s.Name)+" -p "+remediation.Quote(string(patch)))
	plan.Undo = []string{kubectl + " patch service " + remediation.Quote(s.Name) + " --type=json -p " + remediation.Quote(string(undo))}
	if len(s.Ports) > 0 {
		local := s.Ports[0]
		if local < 1024 { // for root alone
			local += 8000
		}
		plan.After = append(plan.After, remediation.Note("over_ssh", "port", strconv.Itoa(s.Ports[0]), "address", fmt.Sprintf("127.0.0.1:%d", local), "command",
			fmt.Sprintf("%s port-forward service/%s %d:%d", kubectl, remediation.Quote(s.Name), local, s.Ports[0])))
	}
	plan.After = append(plan.After, remediation.Note("k8s_own_file", "name", s.Name))
	return plan
}
