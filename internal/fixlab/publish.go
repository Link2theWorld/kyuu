package fixlab

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/remediation"
)

//go:generate env FIXLAB_PUBLISH=1 go test -count=1 -run TestPublished .

// fix is a template in the table. untried says why the lab does not try it.
type fix struct {
	template, title, untried string
	on                       []System // Systems when empty
}

func (f fix) systems() []System {
	if f.on != nil {
		return f.on
	}
	return Systems
}

// fixes lists the templates in the order of the table.
var fixes = []fix{
	{template: remediation.TemplateZT02ClosePort, title: "Close a port to the internet"},
	{template: remediation.TemplateZT02CloseRoute, title: "Refuse strangers where a web server passes them on"},
	{template: remediation.TemplateZT02SSHRestrictTailscale, title: "Close SSH to the internet behind a private tunnel"},
	{template: remediation.TemplateZT02SSHKeysOnly, title: "Log in with keys only"},
	{template: remediation.TemplateZT02AIServiceSettings, title: "Settings of AI services"},
	{template: remediation.TemplateZT06ContainerLeastPrivilege, title: "Take privileges from a container"},
	{template: remediation.TemplateID01RemoveOrphanSSHKey, title: "Remove an unknown SSH key"},
	{template: remediation.TemplateID02RevokeNopasswdSudo, title: "Ask for a password at sudo"},
	{template: remediation.TemplateID03DisableLegacyAccount, title: "Lock an account nobody uses"},
	{template: remediation.TemplateNDAY01UpgradePackage, title: "Upgrade a package"},
	{template: remediation.TemplateNDAY02UpgradeDependency, title: "Upgrade a dependency"},
	{template: remediation.TemplateZT01ComposeSecretRotate, title: "Protect the passwords in a Compose file"},
	{template: remediation.TemplateZT01EnvTokenRotate, title: "Protect the secrets in an .env file"},
	{template: remediation.TemplateZT01SecretOnWebsite, title: "Hide a file with secrets from visitors of a website"},
	{template: remediation.TemplateZT01DefaultPassword, title: "Change a default password"},
	{template: remediation.TemplateKeepChange, title: "Keep a change before it undoes itself"},
	{template: remediation.TemplateZT01SecretInCode, title: "Take a secret out of code", untried: "it is a change in the code of a program"},
	{template: remediation.TemplateProxyRejectBareIPTLS, title: "Show nobody a certificate who names no website"},
	{template: remediation.TemplateProxyHideVersion, title: "Keep the version of the web server out of its answers"},
	{template: remediation.TemplateReconHideMetadata, title: "Hide the description of an API", untried: "it is a setting in the code of a program"},
	{template: remediation.TemplateReconRemoveSourceMaps, title: "Leave source maps out of a website", untried: "it is a setting of the program that builds a website"},
	{template: remediation.TemplateReconRotateBundleKey, title: "Take a key out of a website", untried: "it is a change in the code of a website"},
	{template: remediation.TemplateReconRestrictPublicKey, title: "Limit the keys in a website", untried: "it is a setting at the provider of a key"},
	{template: remediation.TemplateReconCleanRuntimeConfig, title: "Take internal settings out of a website", untried: "it is a change in the code of a website"},
	{template: remediation.TemplateReconDisableDebugErrors, title: "Keep details out of error pages", untried: "it is a setting in the code of a program"},
	{template: remediation.TemplateReconReviewAPIDisclosure, title: "Check the addresses that a website names", untried: "it is a change in the code of a website"},
}

// byHand is the variant of a plan without commands whose notes end the problem.
const byHand = "by hand"

// Table renders the results for docs/FIXES.md.
func Table(results []Result) string {
	var b strings.Builder
	b.WriteString(`# Fixes tried on real systems

Generated from ` + "`internal/fixlab/results`" + ` by ` + "`go generate ./internal/fixlab`" + `. Each cell is one run of the [fix lab](FIXLAB.md) on a server with the problem: audit, fix, audit again, restart, undo.

A stand-in is a machine that answers like the provider. The program of the provider, such as ` + "`aws`" + ` or ` + "`gh`" + `, runs against it.
`)
	for _, fix := range slices.Concat(fixes, offHost) {
		fmt.Fprintf(&b, "\n## %s\n\n`%s`\n", fix.title, fix.template)
		if fix.untried != "" {
			fmt.Fprintf(&b, "\nNot tried: %s.\n", fix.untried)
			continue
		}
		b.WriteString("\n| Setup |")
		for _, sys := range fix.systems() {
			fmt.Fprintf(&b, " %s |", sys.Name)
		}
		b.WriteString("\n| --- |" + strings.Repeat(" --- |", len(fix.systems())) + "\n")
		var reasons []string
		for i, r := range results {
			if r.Template != fix.template || i > 0 && results[i-1].Template == r.Template && results[i-1].Setup == r.Setup {
				continue
			}
			fmt.Fprintf(&b, "| %s |", r.About)
			for _, sys := range fix.systems() {
				cell := "–"
				if j := slices.IndexFunc(results, func(o Result) bool { return o.Template == r.Template && o.Setup == r.Setup && o.System == sys.ID }); j >= 0 {
					cell = results[j].cell(&reasons)
				}
				fmt.Fprintf(&b, " %s |", cell)
			}
			b.WriteString("\n")
		}
		if len(reasons) > 0 {
			b.WriteString("\n")
		}
		for i, reason := range reasons {
			fmt.Fprintf(&b, "%d. %s\n", i+1, reason)
		}
	}
	b.WriteString("\n## Not tried\n\n| Fixes | Why |\n| --- | --- |\n")
	for _, u := range untried {
		fmt.Fprintf(&b, "| `%s` | %s |\n", strings.Join(u.templates, "`, `"), u.why)
	}
	return b.String()
}

// cell is the outcome in the table. A reason is a footnote below it.
func (r Result) cell(reasons *[]string) string {
	footnote := func(reason string) string {
		i := slices.Index(*reasons, reason)
		if i < 0 {
			i = len(*reasons)
			*reasons = append(*reasons, reason)
		}
		return fmt.Sprintf("<sup>%d</sup>", i+1)
	}
	switch {
	case r.Status == NotApplicable:
		return "n/a" + footnote(r.Detail)
	case r.Status == Fail:
		return "✗" + footnote("Failed at: "+r.Step)
	case r.Variant == byHand:
		return "✓ " + byHand + footnote(r.Detail)
	case len(r.Commands) == 0:
		return "no commands" + footnote(r.Detail)
	case r.Detail != "":
		return "✓ " + r.Variant + footnote(r.Detail)
	}
	return "✓ " + r.Variant
}

// Tested returns internal/remediation/tested.json: the systems on which every run of a fix passed, by template and
// variant.
func Tested(results []Result) string {
	out := map[string]map[string][]string{}
	for _, sys := range slices.Concat(Systems, Clusters, StandIns) {
		passed := map[[2]string]bool{}
		for _, r := range results {
			if key := [2]string{r.Template, r.Variant}; r.System == sys.ID && len(r.Commands) > 0 {
				all, seen := passed[key]
				passed[key] = r.Status == Pass && (all || !seen)
			}
		}
		for key, all := range passed {
			if !all {
				continue
			}
			if out[key[0]] == nil {
				out[key[0]] = map[string][]string{}
			}
			out[key[0]][key[1]] = append(out[key[0]][key[1]], sys.Name)
		}
	}
	raw, _ := json.MarshalIndent(out, "", "  ")
	return string(raw) + "\n"
}
