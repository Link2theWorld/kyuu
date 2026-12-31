package fixlab

import (
	"encoding/json"
	"fmt"
	"regexp"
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
	{template: remediation.TemplateZT04SegmentNetwork, title: "Keep one machine of the private network away from a port"},
	{template: remediation.TemplateBlockOutbound, title: "Refuse connections to an address on the internet"},
	{template: remediation.TemplateLimitOutbound, title: "Limit what a server connects to", untried: "it has no commands: only the owner knows what the programs of the server need"},
	{template: remediation.TemplateReviewTunnelTool, title: "A tool that lets people in past the firewall", untried: "it has no commands: the tool can be the way its owner logs in"},
	{template: remediation.TemplateReviewModelAPI, title: "A connection to an AI service", untried: "it has no commands: only the owner knows whether the program needs it"},
	{template: remediation.TemplatePublicName, title: "A management service with a public name", untried: "it has no commands: it is a setting at Cloudflare"},
	{template: remediation.TemplateRouteLogin, title: "An admin address without a login in front"},
	{template: remediation.TemplateRequestLimit, title: "An address that answers without a limit"},
	{template: remediation.TemplateLoginExpiry, title: "Logins that never end", untried: "it has no commands: it names the setting, the file and the line"},
	{template: remediation.TemplateDeletedProgram, title: "A program that runs without a file"},
	{template: remediation.TemplateShellBelowService, title: "A shell below a service"},
	{template: remediation.TemplateDisguisedProgram, title: "A program with the name of a system process"},
	{template: remediation.TemplateConnection, title: "A program with a connection that speaks against it"},
	{template: remediation.TemplatePreloadedLibrary, title: "A library that every program loads"},
	{template: remediation.TemplateStartsByItself, title: "Something suspicious that starts by itself"},
	{template: remediation.TemplateWebScript, title: "A script of unknown origin in a website"},
	{template: remediation.TemplateProbe, title: "Traces of an attack program"},
	{template: remediation.TemplateContainerFiles, title: "A container whose files were changed"},
	{template: remediation.TemplateFoundTool, title: "A tunnel tool in a capture", untried: "it has no commands: the tool can be the way its owner logs in"},
	{template: remediation.TemplateFoundModelAPI, title: "A connection to an AI service in a capture", untried: "it has no commands: only the owner knows whether the program needs it"},
	{template: remediation.TemplateDatabaseLog, title: "A database log in a website", untried: "it has no commands: it names the setting, the file and the line"},
	{template: remediation.TemplatePageScript, title: "Code in a payment page with a hidden address", untried: "it has no commands: the file has to come from the release of the shop"},
	{template: remediation.TemplateChatCode, title: "Suspicious code in Open WebUI", untried: inApplication},
	{template: remediation.TemplateChatFunction, title: "A function of Open WebUI that runs what people write", untried: inApplication},
	{template: remediation.TemplateGatewayKeys, title: "Keys of unknown origin in LiteLLM", untried: inApplication},
	{template: remediation.TemplateGatewayDatabase, title: "Settings of LiteLLM in its database", untried: inApplication},
	{template: remediation.TemplateGatewayRoute, title: "A model of LiteLLM at an unlisted address", untried: inApplication},
	{template: remediation.TemplateGatewayCallback, title: "A setting of LiteLLM with an unknown address", untried: inApplication},
	{template: remediation.TemplateGatewayToolServer, title: "A tool server of LiteLLM that runs a command", untried: inApplication},
	{template: remediation.TemplateGatewayCode, title: "Code in the settings of LiteLLM", untried: inApplication},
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
	{template: remediation.TemplateProxyVisitorAddress, title: "Log the address of the visitor in place of the proxy's"},
	{template: remediation.TemplateProxyRefuseScripts, title: "Refuse scripts in a directory for uploads", untried: "it has no commands: it names the line for the settings and where it goes"},
	{template: remediation.TemplateReconHideMetadata, title: "Hide the description of an API", untried: "it is a setting in the code of a program"},
	{template: remediation.TemplateReconRemoveSourceMaps, title: "Leave source maps out of a website", untried: "it is a setting of the program that builds a website"},
	{template: remediation.TemplateReconRotateBundleKey, title: "Take a key out of a website", untried: "it is a change in the code of a website"},
	{template: remediation.TemplateReconRestrictPublicKey, title: "Limit the keys in a website", untried: "it is a setting at the provider of a key"},
	{template: remediation.TemplateReconCleanRuntimeConfig, title: "Take internal settings out of a website", untried: "it is a change in the code of a website"},
	{template: remediation.TemplateReconDisableDebugErrors, title: "Keep details out of error pages", untried: "it is a setting in the code of a program"},
	{template: remediation.TemplateReconReviewAPIDisclosure, title: "Check the addresses that a website names", untried: "it is a change in the code of a website"},
}

// inApplication says why the lab does not try a plan.
const inApplication = "it has no commands: it names what to look for in the settings of the application"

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

// labAddress is the address of a server in the lab. It differs from run to run.
var labAddress = regexp.MustCompile(`\b203\.0\.113\.\d+\b`)

// cell is the outcome in the table. A reason is a footnote below it.
func (r Result) cell(reasons *[]string) string {
	footnote := func(reason string) string {
		reason = labAddress.ReplaceAllString(reason, "203.0.113.50")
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
	}
	cell := "✓ " + r.Variant
	if len(r.Commands) == 0 {
		cell = "no commands" + footnote(r.Detail)
	} else if r.Detail != "" {
		cell += footnote(r.Detail)
	}
	if r.Program != "" {
		cell += footnote("With the real program: " + r.Program)
	}
	return cell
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
