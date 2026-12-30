package fixlab

import (
	"slices"

	"github.com/Link2theWorld/kyuu/internal/ad"
	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/k8s"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// Clusters lists the versions of Kubernetes on which the fixes for a cluster are tried. k3s brings them.
var Clusters = []System{
	{"k8s-1.35", "Kubernetes 1.35", "rancher/k3s:v1.35.12-k3s1", ""},
	{"k8s-1.37", "Kubernetes 1.37", "rancher/k3s:v1.37.4-k3s1", ""},
}

// StandIns lists the providers whose programs run in the lab against a machine that answers like the provider.
var StandIns = []System{
	{ID: "aws", Name: remediation.StandIn("AWS")},
	{ID: "gcp", Name: remediation.StandIn("Google Cloud")},
	{ID: "hetzner", Name: remediation.StandIn("Hetzner Cloud")},
	{ID: "digitalocean", Name: remediation.StandIn("DigitalOcean")},
	{ID: "vultr", Name: remediation.StandIn("Vultr")},
	{ID: "github", Name: remediation.StandIn("GitHub")},
	{ID: "gitlab", Name: remediation.StandIn("GitLab")},
}

func standIns(ids ...string) []System {
	return slices.DeleteFunc(slices.Clone(StandIns), func(s System) bool { return !slices.Contains(ids, s.ID) })
}

// elsewhere holds the templates for what is no host with Linux.
var elsewhere = templates(k8s.RegisterAll, cloud.RegisterAll, ad.RegisterAll)

func templates(register ...func(*core.Registry) error) *core.Registry {
	reg := core.NewRegistry()
	for _, r := range register {
		if err := r(reg); err != nil {
			panic(err)
		}
	}
	return reg
}

// offHost lists the fixes for what is no host with Linux in the order of the table.
var offHost = []fix{
	{template: k8s.TemplateK8sPodLeastPrivilege, title: "Take privileges from a pod", on: Clusters},
	{template: k8s.TemplateK8sRemoveHostPath, title: "Take the files of its node from a pod", on: Clusters},
	{template: k8s.TemplateK8sIsolateHostNS, title: "Take the processes of its node from a pod", on: Clusters},
	{template: k8s.TemplateK8sDropCapabilities, title: "Take capabilities from a pod", on: Clusters},
	{template: k8s.TemplateK8sRestrictRBAC, title: "Take the rights of an administrator from an account in a cluster", on: Clusters},
	{template: k8s.TemplateK8sIsolateMgmtService, title: "Close a service of a cluster to the internet", on: Clusters},
	{template: cloud.TemplateCloudRestrictSGIngress, title: "Close a port in the firewall of a cloud", on: standIns("aws", "gcp", "hetzner", "digitalocean", "vultr")},
	{template: cloud.TemplateCloudRotateIAMKey, title: "Switch off an old key of a cloud account", on: standIns("aws", "gcp")},
	{template: cloud.TemplateCrossRevokeOffboarded, title: "Take the cloud account from somebody who has left", on: standIns("aws")},
	{template: cloud.TemplateOrgEnforce2FA, title: "Ask an organization for a second factor", on: standIns("gitlab")},
	{template: cloud.TemplateOrgRestrictDeployKey, title: "Take the right to write from a deploy key", on: standIns("github", "gitlab")},
}

// untried lists the templates that no run covers, and why.
var untried = []struct {
	why       string
	templates []string
}{
	{"The plans hold no commands. They name the page of the provider and what to do there.", []string{
		cloud.TemplateCloudEnforceConsoleMFA, cloud.TemplateOrgReviewCollaborator, cloud.TemplateIdPEnforceMFA, cloud.TemplateIdPContainSpray,
		cloud.TemplateIdPResetAccount, cloud.TemplateIdPResetServiceAccount, cloud.TemplateIdPReviewAppCredential,
		cloud.TemplateIdPReplaceAppKey,
	}},
	{"The lab has no Windows. `internal/fixlab/windows.ps1` holds the checks, and the workflow `Fix lab for Windows` has not run yet.", []string{
		remediation.TemplateWindowsFirewallOn, remediation.TemplateWindowsRDPNLA, remediation.TemplateWindowsSMB1Off,
		remediation.TemplateWindowsDefenderOn, remediation.TemplateWindowsAutostart,
	}},
	{"The lab has no domain. The commands follow the reference of Microsoft.", names(templates(ad.RegisterAll).RemediationTemplates())},
}

func names(templates []core.RemediationTemplate) []string {
	out := make([]string, len(templates))
	for i, t := range templates {
		out[i] = t.ID()
	}
	return out
}
