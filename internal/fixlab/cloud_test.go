//go:build fixlab

package fixlab

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// cloudSetup is a problem at a provider. The machine that plays the providers has it from the start.
type cloudSetup struct {
	setup
	on string // the ID of the system
	// state is a script that prints what the commands may change.
	state string
	// once is what the provider answers when there is nothing left to take away. The commands then fail the second time.
	once string
}

// moto plays AWS. The other providers are in the package standin.
const moto = "motoserver/moto:5.2.6"

// providerNames are the names of the interfaces that kyuu and the programs of the providers talk to.
var providerNames = []string{
	"iam.amazonaws.com", "ec2.eu-central-1.amazonaws.com", "sts.amazonaws.com", "sts.eu-central-1.amazonaws.com",
	"api.hetzner.cloud", "api.digitalocean.com", "api.vultr.com", "compute.googleapis.com", "iam.googleapis.com",
	"api.github.com", "gitlab.com", "shop.okta.com",
}

func TestCloudFixes(t *testing.T) {
	var h *host
	defer func() {
		if h != nil {
			_, _ = docker(nil, "rm", "-fv", h.name+"-moto", h.name+"-providers", h.name+"-cloud")
		}
	}()
	for _, s := range cloudSetups {
		t.Run(s.template+"/"+s.name+"/"+s.on, func(st *testing.T) {
			r := &run{T: st, setup: s.setup, result: Result{Template: s.template, Setup: s.name, About: s.about, System: s.on}}
			defer r.finish()
			if h == nil {
				h = &host{t: st, lab: openLab(st)}
				h.startProviders()
			}
			if r.h, h.t = h, st; h.audits == 0 {
				r.fatalf("the providers did not start")
			}
			r.tryAtProvider(s)
		})
	}
}

// startProviders starts the machine that plays the providers, and a laptop with their programs. Neither has a way out.
func (h *host) startProviders() {
	l := h.lab
	image, err := buildImage("cloud", "cloud.Dockerfile", "")
	if err != nil {
		h.t.Fatal(err)
	}
	h.name, h.work = l.id, "cloud"
	dir := filepath.Join(l.dir, h.work)
	if err := os.Mkdir(dir, 0o755); err != nil {
		h.t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-tags", "fixlab", "-o", filepath.Join(dir, "standin"), "./standin")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if msg, err := cmd.CombinedOutput(); err != nil {
		h.t.Fatalf("build standin: %v\n%s", err, msg)
	}
	h.laptop(`cd /lab/cloud
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj '/CN=fix lab' -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.crt 2>/dev/null
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj '/CN=providers' -keyout tls.key -out tls.csr 2>/dev/null
		printf 'authorityKeyIdentifier=keyid\nsubjectAltName=DNS:` + strings.Join(providerNames, ",DNS:") + `\n' > extensions
		openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile extensions -out tls.crt 2>/dev/null`)

	start := func(name string, args ...string) string {
		h.docker(append([]string{"run", "-d", "--name", name, "--network", wanName}, args...)...)
		ip, _ := addresses(name, wanName)
		return ip
	}
	awsAt := start(l.id+"-moto", "-e", "MOTO_IAM_LOAD_MANAGED_POLICIES=true", moto)
	at := start(l.id+"-providers", "-v", l.dir+":/lab", l.client, "/lab/cloud/standin", awsAt+":5000", "/lab/cloud/tls")
	laptop := []string{"-v", l.dir + ":/lab"}
	for _, name := range providerNames {
		laptop = append(laptop, "--add-host", name+":"+at)
	}
	start(l.id+"-cloud", append(laptop, image)...)
	h.lab = &lab{id: l.id, dir: l.dir, admin: l.id + "-cloud"} // the administrator sits there from now on
	h.laptop("cp /lab/cloud/ca.crt /usr/local/share/ca-certificates/ && update-ca-certificates")

	h.wait("the providers to answer", time.Minute, func() error {
		_, err := h.tryLaptop(signedIn + "curl -sSf https://api.hetzner.cloud/v1/servers && aws sts get-caller-identity")
		return err
	})
	// What a shop has at AWS. moto wants the image of a machine to exist.
	h.laptop(signedIn + `
		group=$(aws ec2 create-security-group --group-name web --description web --query GroupId --output text)
		aws ec2 authorize-security-group-ingress --group-id $group --ip-permissions '[
			{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
			{"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "shop database"}, {"CidrIp": "198.51.100.7/32"}], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]'
		aws ec2 run-instances --security-group-ids $group --image-id $(aws ec2 describe-images --query 'Images[0].ImageId' --output text)
		for user in deploy dave@example.com; do
			aws iam create-user --user-name $user
			aws iam create-access-key --user-name $user
			aws iam attach-user-policy --user-name $user --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
		done
		aws iam create-login-profile --user-name dave@example.com --password lab-only-Dave1`)
	h.laptop(`cd /lab/cloud; export KYUU_PASSPHRASE=` + vaultPassphrase + `
		cat > kyuu.yaml <<EOF
version: 1
cloud:
  accounts:
    - {id: aws, provider: aws, account_id: '123456789012', region: eu-central-1, access_key_id_vault_ref: opaque, secret_key_vault_ref: opaque}
    - {id: hetzner, provider: hetzner, account_id: shop, token_vault_ref: opaque}
    - {id: digitalocean, provider: digitalocean, account_id: shop, token_vault_ref: opaque}
    - {id: vultr, provider: vultr, account_id: shop, token_vault_ref: opaque}
    - {id: gcp, provider: gcp, account_id: shop, token_vault_ref: opaque}
  orgs:
    - {provider: github, name: shop, token_vault_ref: opaque}
    - {provider: gitlab, name: shop, token_vault_ref: opaque}
  idps:
    - {provider: okta, base_url: 'https://shop.okta.com', token_vault_ref: opaque}
EOF
		printf opaque | ../kyuu vault set opaque`)
	h.audits = 1 // without kyuu init, which connects servers
}

// signedIn signs in the programs of the providers. Those in Python do not ask the system whom to trust.
const signedIn = `cd /lab/cloud
export AWS_CA_BUNDLE=$PWD/ca.crt CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE=$PWD/ca.crt
export AWS_ACCESS_KEY_ID=opaque AWS_SECRET_ACCESS_KEY=opaque AWS_DEFAULT_REGION=eu-central-1 AWS_PAGER=
export HCLOUD_TOKEN=opaque DIGITALOCEAN_ACCESS_TOKEN=opaque VULTR_API_KEY=opaque GH_TOKEN=opaque GITLAB_TOKEN=opaque
echo opaque > token; export CLOUDSDK_AUTH_ACCESS_TOKEN_FILE=$PWD/token CLOUDSDK_CORE_DISABLE_USAGE_REPORTING=true CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK=true
`

func (r *run) tryAtProvider(s cloudSetup) {
	state := func() string { return r.h.laptop(signedIn + s.state) }
	typed := func(what string, commands []string) (out, status string) {
		r.at(what)
		t := r.h.laptopTerminal()
		for _, line := range strings.Split(strings.TrimSpace(signedIn), "\n") {
			t.typeCommand(line)
		}
		for _, c := range commands {
			if out, status = t.typeCommand(c); status != "0" {
				break
			}
		}
		r.Logf("exit status %s\n%s", status, out)
		return out, status
	}

	r.at("find the problem")
	first, ours := r.find()
	plan := ours.Remediation
	if r.withheld != "" {
		notes := map[string]core.PlanNote{}
		for _, n := range plan.Before {
			notes[n.Code] = n
		}
		note, ok := notes[r.withheld]
		if !ok || len(plan.Commands) > 0 {
			r.fatalf("want no commands and the note %s, got %+v", r.withheld, plan)
		}
		if r.result.Withheld, r.result.Detail = r.withheld, note.Text; note.Args["command"] == "" {
			return
		}
		plan.Commands, plan.Undo = []string{note.Args["command"]}, []string{notes["cloud_key_on_again"].Args["command"]}
	} else {
		r.result.Variant, r.result.Commands, r.result.Undo = plan.Variant, plan.Commands, plan.Undo
		r.result.writtenFor(ours, nil)
		if again := r.result.plan(); !slices.Equal(again.Commands, plan.Commands) {
			r.fatalf("the results do not hold what the commands depend on. They would be\n%s", strings.Join(again.Commands, "\n"))
		}
	}
	if len(plan.Commands) != 1 || plan.Variant != r.variant {
		r.fatalf("want one command of the variant %q, got %+v", r.variant, plan)
	}
	r.Logf("commands:\n%s", plan.Commands[0])

	start := state()
	if out, status := typed("run the commands", plan.Commands); status != "0" {
		r.fatalf("exit status %s\n%s", status, out)
	}
	fixed := state()
	if fixed == start {
		r.fatalf("nothing has changed:\n%s", start)
	}
	r.Logf("before:\n%s\nafter:\n%s", start, fixed)
	r.gone(first)

	if out, status := typed("run the commands again", plan.Commands); status != "0" && (s.once == "" || !strings.Contains(out, s.once)) {
		r.fatalf("exit status %s\n%s", status, out)
	}
	if now := state(); now != fixed {
		r.fatalf("the second time changed\n%s\nto\n%s", fixed, now)
	}
	if len(plan.Undo) == 0 {
		return
	}
	if out, status := typed("undo", plan.Undo); status != "0" {
		r.fatalf("exit status %s\n%s", status, out)
	}
	if now := state(); now != start {
		r.fatalf("the undo leaves\n%s\nand it was\n%s", now, start)
	}
}

// ask prints a part of what a provider answers.
func ask(url, filter string) string {
	return fmt.Sprintf("curl -sSf 'https://%s' | jq -S '%s'", url, filter)
}

var googleRules = ask("compute.googleapis.com/compute/v1/projects/shop/global/firewalls",
	`.items | map({name, disabled, sourceRanges, allowed: [.allowed[] | .IPProtocol + ":" + .ports[]]})`)

var cloudSetups = []cloudSetup{
	{on: "aws", state: "aws ec2 describe-security-groups --group-names web --query 'SecurityGroups[0].IpPermissions' | jq -S 'sort_by(.FromPort) | map(.IpRanges |= sort_by(.CidrIp))'",
		once: "InvalidPermission.NotFound", // AWS itself answers a second time without an error.
		setup: setup{template: cloud.TemplateCloudRestrictSGIngress, name: "database", about: "Database that everybody can reach",
			rule: cloud.RuleCloudSGUnrestrictedMgmtPort, asset: "aws:123456789012:firewall:", variant: "aws"}},
	{on: "hetzner", state: ask("api.hetzner.cloud/v1/firewalls", ".firewalls | map({name, rules: (.rules | map(.source_ips |= sort) | sort_by(tostring))})"),
		once: "rule was not found",
		setup: setup{template: cloud.TemplateCloudRestrictSGIngress, name: "database", about: "Database that everybody can reach",
			rule: cloud.RuleCloudSGUnrestrictedMgmtPort, asset: "hetzner:shop:firewall:38", variant: "hetzner"}},
	{on: "hetzner", setup: setup{template: cloud.TemplateCloudRestrictSGIngress, name: "login", about: "SSH that everybody can reach, and no other way in",
		rule: cloud.RuleCloudSGUnrestrictedMgmtPort, asset: "hetzner:shop:firewall:37", withheld: "cloud_login_stays"}},
	{on: "digitalocean", state: ask("api.digitalocean.com/v2/firewalls", ".firewalls[0].inbound_rules | sort_by(tostring)"),
		once: "the rule does not exist",
		setup: setup{template: cloud.TemplateCloudRestrictSGIngress, name: "database", about: "Database that everybody can reach",
			rule: cloud.RuleCloudSGUnrestrictedMgmtPort, asset: "digitalocean:shop:firewall:", variant: "digitalocean"}},
	{on: "vultr", state: ask("api.vultr.com/v2/firewalls/cb676a46-66fd-4dfb-b839-443f2e6c0b60/rules", ".firewall_rules | map(del(.id)) | sort_by(tostring)"),
		once: "Invalid rule",
		setup: setup{template: cloud.TemplateCloudRestrictSGIngress, name: "database", about: "Database that everybody can reach",
			rule: cloud.RuleCloudSGUnrestrictedMgmtPort, asset: "vultr:shop:firewall:", variant: "vultr"}},
	{on: "gcp", state: googleRules,
		setup: setup{template: cloud.TemplateCloudRestrictSGIngress, name: "database", about: "Database that everybody can reach",
			rule: cloud.RuleCloudSGUnrestrictedMgmtPort, asset: "gcp:shop:firewall:101", variant: "gcp"}},
	{on: "gcp", state: googleRules,
		setup: setup{template: cloud.TemplateCloudRestrictSGIngress, name: "database-and-web", about: "One rule for a database and a website",
			rule: cloud.RuleCloudSGUnrestrictedMgmtPort, asset: "gcp:shop:firewall:102", variant: "gcp"}},

	{on: "aws", state: "aws iam list-access-keys --user-name deploy", setup: setup{template: cloud.TemplateCloudRotateIAMKey, name: "unused", about: "Old key that nothing uses",
		rule: cloud.RuleCloudIAMStaleAccessKey, asset: ":iam_key:deploy:", variant: "aws"}},
	{on: "gcp", state: ask("iam.googleapis.com/v1/projects/shop/serviceAccounts/deploy@shop.iam.gserviceaccount.com/keys", ".keys"),
		setup: setup{template: cloud.TemplateCloudRotateIAMKey, name: "unused", about: "Old key that nothing uses",
			rule: cloud.RuleCloudIAMStaleAccessKey, asset: ":iam_key:deploy@", variant: "gcp", withheld: "cloud_key_look"}},

	{on: "aws", state: "aws iam list-access-keys --user-name dave@example.com", setup: setup{template: cloud.TemplateCrossRevokeOffboarded, name: "key", about: "Key of somebody who has left",
		rule: cloud.RuleOffboardedUserActiveCred, asset: ":iam_key:dave@example.com:", variant: "aws"}},
	{on: "aws", state: "aws iam get-login-profile --user-name dave@example.com 2>&1 || true", once: "NoSuchEntity",
		setup: setup{template: cloud.TemplateCrossRevokeOffboarded, name: "login", about: "Password of somebody who has left",
			rule: cloud.RuleOffboardedUserActiveCred, asset: ":iam_user:dave@example.com:", variant: "aws login"}},

	{on: "github", state: ask("api.github.com/repos/shop/web/keys", "map({key, title, read_only})"),
		setup: setup{template: cloud.TemplateOrgRestrictDeployKey, name: "deploy-key", about: "Deploy key that can change the code",
			rule: cloud.RuleOrgDeployKeyReadWrite, asset: "github:", variant: "github"}},
	{on: "gitlab", state: ask("gitlab.com/api/v4/projects/3/deploy_keys", "."),
		setup: setup{template: cloud.TemplateOrgRestrictDeployKey, name: "deploy-key", about: "Deploy key that can change the code",
			rule: cloud.RuleOrgDeployKeyReadWrite, asset: "gitlab:", variant: "gitlab"}},
	{on: "gitlab", state: ask("gitlab.com/api/v4/groups/shop", "."),
		setup: setup{template: cloud.TemplateOrgEnforce2FA, name: "owner", about: "Owner without a second factor",
			rule: cloud.RuleOrgAdmin2FADisabled, asset: "gitlab:", variant: "gitlab"}},
}
