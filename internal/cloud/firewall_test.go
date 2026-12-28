package cloud_test

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// firewallAnswers are what each provider says about one firewall, "fw-1", with one rule on the server at 203.0.113.10.
// {port} and {from} are the ports and the first source of the rule.
var firewallAnswers = map[string]map[string]string{
	"aws": {
		"DescribeInstances": `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-1</instanceId><ipAddress>203.0.113.10</ipAddress><groupSet><item><groupId>fw-1</groupId></item></groupSet></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`,
		"DescribeSecurityGroups": `<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>fw-1</groupId><groupName>web</groupName><ipPermissions>
			<item><ipProtocol>tcp</ipProtocol><fromPort>{port}</fromPort><toPort>{port}</toPort><ipRanges><item><cidrIp>{from}</cidrIp><description>it's open</description></item><item><cidrIp>198.51.100.7/32</cidrIp></item></ipRanges><ipv6Ranges><item><cidrIpv6>::/0</cidrIpv6></item></ipv6Ranges></item>
		</ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>`,
		"DescribeNetworkInterfaces": `<DescribeNetworkInterfacesResponse><networkInterfaceSet><item><networkInterfaceId>eni-1</networkInterfaceId><groupSet><item><groupId>fw-1</groupId></item></groupSet></item></networkInterfaceSet></DescribeNetworkInterfacesResponse>`,
	},
	"hetzner": {
		"/firewalls": `{"firewalls":[{"id":1,"name":"web","applied_to":[{"type":"label_selector","applied_to_resources":[{"type":"server","server":{"id":55}}]}],"rules":[
			{"direction":"in","protocol":"tcp","port":"{port}","source_ips":["{from}","::/0"],"description":"it's open"}]}]}`,
		"/servers": `{"servers":[{"id":55,"name":"web-1","public_net":{"ipv4":{"ip":"203.0.113.10"}}}]}`,
	},
	"digitalocean": {
		"/firewalls": `{"firewalls":[{"id":"fw-1","name":"web","tags":["web"],"inbound_rules":[
			{"action":"allow","protocol":"tcp","ports":"{port}","sources":{"addresses":["{from}","::/0"]}}]}]}`,
		"/droplets": `{"droplets":[{"id":55,"name":"web-1","tags":["web"],"networks":{"v4":[{"ip_address":"203.0.113.10","type":"public"}]}}]}`,
	},
	"vultr": {
		"/instances":            `{"instances":[{"id":"v-1","label":"web-1","main_ip":"203.0.113.10","firewall_group_id":"fw-1"}]}`,
		"/firewalls":            `{"firewall_groups":[{"id":"fw-1","description":"web","instance_count":1}]}`,
		"/firewalls/fw-1/rules": `{"firewall_rules":[{"id":3,"action":"accept","protocol":"tcp","port":"{port}","subnet":"0.0.0.0","subnet_size":0,"ip_type":"v4","source":"","notes":"it's open"}]}`,
	},
	"gcp": {
		"/projects/shop/aggregated/instances": `{"items":{"zones/europe-west3-a":{"instances":[{"id":"9","name":"web-1","networkInterfaces":[{"accessConfigs":[{"natIP":"203.0.113.10"}]}]}]}}}`,
		"/projects/shop/global/firewalls":     `{"items":[{"id":"77","name":"web","direction":"INGRESS","sourceRanges":["{from}"],"allowed":[{"IPProtocol":"tcp","ports":["{port}"]}]}]}`,
	},
}

// readCloud returns the facts that the collector of a provider reads from the answers, with pairs replaced in them.
func readCloud(t *testing.T, provider string, answers map[string]string, pairs ...string) []core.Fact {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		body := cmp.Or(answers[q.Get("Action")], answers[r.URL.Path+"?"+q.Get("role")+q.Get("filter")], answers[r.URL.Path])
		if body == "" {
			body = "{}"
			if action := q.Get("Action"); action != "" {
				body = "<" + action + "Response/>"
			}
		}
		if status := map[string]int{"403": http.StatusForbidden, "404": http.StatusNotFound}[body]; status != 0 {
			w.WriteHeader(status)
			return
		}
		_, _ = w.Write([]byte(strings.NewReplacer(pairs...).Replace(body)))
	}))
	defer srv.Close()
	vault := newTestVault(t, map[string]string{"t": "token"})
	now := func() time.Time { return time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC) }
	var col core.Collector
	switch provider {
	case "aws":
		col = cloud.NewAWSCollector(cloud.AWSCollectorConfig{AccountID: "123456789012", Region: "eu-central-1", EC2BaseURL: srv.URL, IAMBaseURL: srv.URL,
			Vault: vault, AccessKeyIDVaultRef: "t", SecretKeyVaultRef: "t", HTTPClient: srv.Client(), Now: now})
	case "hetzner":
		col = cloud.NewHetznerCollector(cloud.HetznerCollectorConfig{ProjectID: "shop", BaseURL: srv.URL, Vault: vault, TokenVaultRef: "t", HTTPClient: srv.Client()})
	case "digitalocean":
		col = cloud.NewDigitalOceanCollector(cloud.DigitalOceanCollectorConfig{AccountID: "shop", BaseURL: srv.URL, Vault: vault, TokenVaultRef: "t", HTTPClient: srv.Client()})
	case "vultr":
		col = cloud.NewVultrCollector(cloud.VultrCollectorConfig{AccountID: "shop", BaseURL: srv.URL, Vault: vault, TokenVaultRef: "t", HTTPClient: srv.Client()})
	case "gcp":
		col = cloud.NewGCPCollector(cloud.GCPCollectorConfig{ProjectID: "shop", ComputeBaseURL: srv.URL, IAMBaseURL: srv.URL, Vault: vault, TokenVaultRef: "t", HTTPClient: srv.Client(), Now: now})
	case "github":
		col = cloud.NewGitHubOrgCollector(cloud.GitHubOrgCollectorConfig{Org: "shop", APIBaseURL: srv.URL, Vault: vault, TokenVaultRef: "t", HTTPClient: srv.Client()})
	case "gitlab":
		col = cloud.NewGitLabGroupCollector(cloud.GitLabGroupCollectorConfig{Group: "shop/web", APIBaseURL: srv.URL, Vault: vault, TokenVaultRef: "t", HTTPClient: srv.Client()})
	case "google_workspace":
		col = cloud.NewGoogleWorkspaceCollector(cloud.GoogleWorkspaceCollectorConfig{Domain: "example.com", BaseURL: srv.URL, Vault: vault, TokenVaultRef: "t", HTTPClient: srv.Client()})
	case "entra_id":
		col = cloud.NewEntraIDCollector(cloud.EntraIDCollectorConfig{BaseURL: srv.URL, Vault: vault, TokenVaultRef: "t", HTTPClient: srv.Client()})
	case "okta":
		col = cloud.NewOktaCollector(cloud.OktaCollectorConfig{BaseURL: srv.URL, Vault: vault, TokenVaultRef: "t", HTTPClient: srv.Client()})
	}
	facts, err := col.Collect(context.Background(), core.TargetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

// machine returns the facts of an audited server at 203.0.113.10 with some sockets, each as address, port, process.
func machine(tunnel bool, sockets ...string) []core.Fact {
	facts := []core.Fact{
		core.NewFact("ssh", "web-1", "host.meta", "web-1", map[string]any{"os_id": "debian", "os_version": "12", "public_ip": "203.0.113.10", "collector_version": "1"}),
		core.NewFact("ssh", "web-1", "host.network", "web-1", map[string]any{"addresses": []string{"eth0 10.0.0.5/24"}, "address": "web.example.com", "login_address": "10.0.0.5"}),
		core.NewFact("ssh", "web-1", "host.sshd", "web-1", map[string]any{"ports": []int{22}, "password_auth": false, "pubkey_auth": true}),
		core.NewFact("ssh", "web-1", "host.socket", "ssh", map[string]any{"proto": "tcp", "bind_address": "0.0.0.0", "port": 22, "process": "sshd", "service": "ssh", "firewall_allowed": true}),
	}
	if tunnel {
		facts = append(facts, core.NewFact("ssh", "web-1", "host.tunnel", "ts", map[string]any{
			"kind": "tailscale", "interface": "tailscale0", "addresses": []string{"100.64.0.5/32"}, "active": true,
		}))
	}
	for _, s := range sockets {
		f := strings.Fields(s)
		var port int
		_, _ = fmt.Sscan(f[1], &port)
		facts = append(facts, core.NewFact("ssh", "web-1", "host.socket", s, map[string]any{
			"proto": "tcp", "bind_address": f[0], "port": port, "process": f[2], "firewall_allowed": true, "clients": f[3:],
		}))
	}
	return facts
}

// cloudFindings runs the rules for clouds and writes the plans, as an audit does.
func cloudFindings(t *testing.T, facts []core.Fact) []core.Finding {
	t.Helper()
	return ruleFindings(t, cloud.CloudRules(), facts)
}

func ruleFindings(t *testing.T, rules []core.Rule, facts []core.Fact) []core.Finding {
	t.Helper()
	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(facts, &cfg, time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))
	var findings []core.Finding
	for _, r := range rules {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatal(err)
		}
		findings = append(findings, fs...)
	}
	return writePlans(t, findings, facts)
}

func writePlans(t *testing.T, findings []core.Finding, facts []core.Fact) []core.Finding {
	t.Helper()
	reg := core.NewRegistry()
	if err := cloud.RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	return remediation.AttachRemediations(reg, findings, facts)
}

// A port that many programs use says little about the one behind it. The server says more, when the audit read it.
func TestPortsThatManyProgramsUse(t *testing.T) {
	for name, tc := range map[string]struct {
		port string
		host []core.Fact
		want string
	}{
		"nobody looked at the server: 3000":   {port: "3000", want: "LOW HETZNER firewall web lets everybody in on TCP 3000"},
		"nobody looked at the server: 8000":   {port: "8000", want: "LOW HETZNER firewall web lets everybody in on TCP 8000"},
		"nobody looked at the server: 9000":   {port: "9000", want: "LOW HETZNER firewall web lets everybody in on TCP 9000"},
		"a range":                             {port: "8000-8003", want: "LOW HETZNER firewall web lets everybody in on TCP 8000-8003"},
		"a website port":                      {port: "443"},
		"a website":                           {port: "8000", host: machine(false, "0.0.0.0 8000 nginx")},
		"a program of the owner":              {port: "3000", host: machine(false, "0.0.0.0 3000 node")},
		"nobody listens":                      {port: "9000", host: machine(false)},
		"it listens for the host only":        {port: "9000", host: machine(false, "127.0.0.1 9000 php-fpm")},
		"a program that the audit cannot see": {port: "9000", host: machine(false, "0.0.0.0 9000 -"), want: "LOW HETZNER firewall web lets everybody in on TCP 9000"},
		"a panel for the owner":               {port: "3000", host: machine(false, "0.0.0.0 3000 grafana"), want: "HIGH HETZNER firewall web open to 0.0.0.0/0 (TCP 3000)"},
		"a database that nobody runs":         {port: "3306", host: machine(false)},
		"a database, server not read":         {port: "3306", want: "HIGH HETZNER firewall web open to 0.0.0.0/0 (TCP 3306)"},
		"SSH, server not read":                {port: "22", want: "MEDIUM HETZNER firewall web open to 0.0.0.0/0 (TCP 22)"},
		"SSH with keys only":                  {port: "22", host: machine(false), want: "LOW HETZNER firewall web open to 0.0.0.0/0 (TCP 22)"},
	} {
		t.Run(name, func(t *testing.T) {
			facts := append(readCloud(t, "hetzner", firewallAnswers["hetzner"], "{port}", tc.port, "{from}", "0.0.0.0/0"), tc.host...)
			var got []string
			for _, f := range cloudFindings(t, facts) {
				got = append(got, string(f.Severity)+" "+f.Title)
				if f.Severity == core.RiskLow && len(f.Remediation.Commands) > 0 {
					t.Errorf("commands for a port that may be fine: %s", f.Remediation.Commands)
				}
			}
			if strings.Join(got, "\n") != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// Each provider names a rule in its own way, and the command has to name the whole rule.
func TestCloudPortIsClosedAndOpenedAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		provider, port, from string
		do, undo             string
	}{
		"AWS": {
			provider: "aws", port: "3306", from: "0.0.0.0/0",
			do:   `aws ec2 revoke-security-group-ingress --region eu-central-1 --group-id fw-1 --ip-permissions '[{"IpProtocol":"tcp","FromPort":3306,"ToPort":3306,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]},{"IpProtocol":"tcp","FromPort":3306,"ToPort":3306,"Ipv6Ranges":[{"CidrIpv6":"::/0"}]}]' --query Return --output text`,
			undo: `aws ec2 authorize-security-group-ingress --region eu-central-1 --group-id fw-1 --ip-permissions '[{"IpProtocol":"tcp","FromPort":3306,"ToPort":3306,"IpRanges":[{"CidrIp":"0.0.0.0/0","Description":"it'\''s open"}]},{"IpProtocol":"tcp","FromPort":3306,"ToPort":3306,"Ipv6Ranges":[{"CidrIpv6":"::/0"}]}]' --query Return --output text`,
		},
		"Hetzner": {
			provider: "hetzner", port: "3306", from: "0.0.0.0/0",
			do:   `hcloud firewall delete-rule --direction in --protocol tcp --port 3306 --source-ips 0.0.0.0/0,::/0 --description 'it'\''s open' 1`,
			undo: `hcloud firewall add-rule --direction in --protocol tcp --port 3306 --source-ips 0.0.0.0/0,::/0 --description 'it'\''s open' 1`,
		},
		"Hetzner, and an address that keeps its access": {
			provider: "hetzner", port: "3306", from: "198.51.100.7/32",
			do: `hcloud firewall delete-rule --direction in --protocol tcp --port 3306 --source-ips 198.51.100.7/32,::/0 --description 'it'\''s open' 1 &&
  hcloud firewall add-rule --direction in --protocol tcp --port 3306 --source-ips 198.51.100.7/32 --description 'it'\''s open' 1`,
			undo: `hcloud firewall delete-rule --direction in --protocol tcp --port 3306 --source-ips 198.51.100.7/32 --description 'it'\''s open' 1 &&
  hcloud firewall add-rule --direction in --protocol tcp --port 3306 --source-ips 198.51.100.7/32,::/0 --description 'it'\''s open' 1`,
		},
		"DigitalOcean": {
			provider: "digitalocean", port: "3306", from: "0.0.0.0/0",
			do:   `doctl compute firewall remove-rules fw-1 --inbound-rules protocol:tcp,ports:3306,address:0.0.0.0/0,address:::/0`,
			undo: `doctl compute firewall add-rules fw-1 --inbound-rules protocol:tcp,ports:3306,address:0.0.0.0/0,address:::/0`,
		},
		"DigitalOcean, and an address that keeps its access": {
			provider: "digitalocean", port: "3306", from: "198.51.100.7/32",
			do: `doctl compute firewall remove-rules fw-1 --inbound-rules protocol:tcp,ports:3306,address:198.51.100.7/32,address:::/0 &&
  doctl compute firewall add-rules fw-1 --inbound-rules protocol:tcp,ports:3306,address:198.51.100.7/32`,
			undo: `doctl compute firewall remove-rules fw-1 --inbound-rules protocol:tcp,ports:3306,address:198.51.100.7/32 &&
  doctl compute firewall add-rules fw-1 --inbound-rules protocol:tcp,ports:3306,address:198.51.100.7/32,address:::/0`,
		},
		"Vultr": {
			provider: "vultr", port: "3306",
			do:   `vultr-cli firewall rule delete fw-1 3`,
			undo: `vultr-cli firewall rule create fw-1 --ip-type=v4 --protocol=tcp --subnet=0.0.0.0 --size=0 --port=3306 --notes='it'\''s open'`,
		},
		"Google Cloud": {
			provider: "gcp", port: "3306", from: "0.0.0.0/0",
			do:   `gcloud compute firewall-rules update web --project=shop --quiet --disabled`,
			undo: `gcloud compute firewall-rules update web --project=shop --quiet --no-disabled`,
		},
		"Google Cloud, a rule with a website in it": {
			provider: "gcp", port: `3306","443`, from: "0.0.0.0/0",
			do:   `gcloud compute firewall-rules update web --project=shop --quiet --allow=tcp:443`,
			undo: `gcloud compute firewall-rules update web --project=shop --quiet --allow=tcp:3306,tcp:443`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			facts := readCloud(t, tc.provider, firewallAnswers[tc.provider], "{port}", tc.port, "{from}", tc.from)
			facts = append(facts, machine(false, "0.0.0.0 3306 mysqld 198.51.100.7 10.0.0.9")...)
			found := cloudFindings(t, facts)
			if len(found) != 1 {
				t.Fatalf("%d findings: %+v", len(found), found)
			}
			plan := found[0].Remediation
			if got := strings.Join(plan.Commands, "\n"); got != tc.do {
				t.Errorf("command\n%s\nwant\n%s", got, tc.do)
			}
			if got := strings.Join(plan.Undo, "\n"); got != tc.undo {
				t.Errorf("undo\n%s\nwant\n%s", got, tc.undo)
			}
			cut := slices.IndexFunc(plan.Before, func(n core.PlanNote) bool { return n.Code == "clients_cut_off" })
			if cut < 0 || plan.Before[cut].Args["clients"] != "198.51.100.7" {
				t.Errorf("nothing says who loses the connection: %+v", plan.Before)
			}
			if len(plan.After) != 1 || plan.After[0].Args["command"] != "ssh -L 3306:127.0.0.1:3306 <user>@web.example.com" {
				t.Errorf("nothing says how the owner gets there: %+v", plan.After)
			}
			assertCopyRulesAndNoSecrets(t, found)
		})
	}
}

// A firewall that opens two databases closes both, and leaves SSH open for the administrator.
func TestEveryOpenPortOfAFirewallIsClosed(t *testing.T) {
	const awsRule = `<item><ipProtocol>tcp</ipProtocol><fromPort>%[1]d</fromPort><toPort>%[1]d</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>`
	for provider, tc := range map[string]struct {
		page, before, rule, after string
		closed                    string // what the commands say of a port that they close
	}{
		"aws": {"DescribeSecurityGroups", `<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>fw-1</groupId><groupName>web</groupName><ipPermissions>`,
			awsRule, `</ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>`, `"FromPort":%d,`},
		"hetzner": {"/firewalls", `{"firewalls":[{"id":1,"name":"web","applied_to":[{"type":"server","server":{"id":55}}],"rules":[`,
			`{"direction":"in","protocol":"tcp","port":"%d","source_ips":["0.0.0.0/0"]}`, `]}]}`, "--port %d "},
		"digitalocean": {"/firewalls", `{"firewalls":[{"id":"fw-1","name":"web","droplet_ids":[55],"inbound_rules":[`,
			`{"protocol":"tcp","ports":"%d","sources":{"addresses":["0.0.0.0/0"]}}`, `]}]}`, "ports:%d,"},
		"vultr": {"/firewalls/fw-1/rules", `{"firewall_rules":[`,
			`{"id":%[1]d,"action":"accept","protocol":"tcp","port":"%[1]d","subnet":"0.0.0.0","subnet_size":0,"ip_type":"v4"}`, `]}`, "delete fw-1 %d"},
	} {
		t.Run(provider, func(t *testing.T) {
			answers := maps.Clone(firewallAnswers[provider])
			var rules []string
			for _, port := range []int{22, 3306, 6379} {
				rules = append(rules, fmt.Sprintf(tc.rule, port))
			}
			between := ","
			if provider == "aws" {
				between = ""
			}
			answers[tc.page] = tc.before + strings.Join(rules, between) + tc.after
			found := cloudFindings(t, readCloud(t, provider, answers))
			if len(found) != 1 {
				t.Fatalf("%d findings: %+v", len(found), found)
			}
			commands := strings.Join(found[0].Remediation.Commands, "\n") + "\n"
			for port, closed := range map[int]bool{22: false, 3306: true, 6379: true} {
				if strings.Contains(commands, fmt.Sprintf(tc.closed, port)) != closed {
					t.Errorf("port %d, want closed %v, by\n%s", port, closed, commands)
				}
			}
		})
	}
}

// The rule that lets the administrator in stays until there is another way in, and one for many ports is not deleted.
func TestCloudFirewallPlanKeepsTheWayIn(t *testing.T) {
	for name, tc := range map[string]struct {
		port     string
		host     []core.Fact
		before   string
		commands int
	}{
		"nobody looked at the server":      {port: "22", before: "cloud_login_stays"},
		"no tunnel":                        {port: "22", host: machine(false), before: "cloud_login_stays"},
		"a tunnel":                         {port: "22", host: machine(true), before: "login_over_tunnel,signed_in_program", commands: 1},
		"a remote desktop":                 {port: "3389", before: "cloud_login_stays"},
		"every port, server not read":      {port: "any", before: "cloud_rule_wide"},
		"every port, server read":          {port: "any", host: machine(true), before: "cloud_rule_wide,cloud_answering"},
		"a range with a database":          {port: "3300-3310", before: "cloud_rule_wide"},
		"a database, server not read":      {port: "3306", before: "cloud_users_unread,signed_in_program", commands: 1},
		"a port of many programs":          {port: "8080", before: "cloud_port_look,cloud_servers_unread"},
		"the same, but nothing is visible": {port: "8080", host: machine(false, "0.0.0.0 8080 -"), before: "cloud_port_look"},
	} {
		t.Run(name, func(t *testing.T) {
			facts := append(readCloud(t, "hetzner", firewallAnswers["hetzner"], "{port}", tc.port, "{from}", "0.0.0.0/0"), tc.host...)
			found := cloudFindings(t, facts)
			if len(found) != 1 {
				t.Fatalf("%d findings: %+v", len(found), found)
			}
			var codes []string
			for _, n := range found[0].Remediation.Before {
				codes = append(codes, n.Code)
			}
			if got := strings.Join(codes, ","); got != tc.before || len(found[0].Remediation.Commands) != tc.commands {
				t.Errorf("%s with %d commands, want %s with %d", got, len(found[0].Remediation.Commands), tc.before, tc.commands)
			}
		})
	}
}

// These let nobody in, or not everybody.
func TestCloudRulesThatAreFine(t *testing.T) {
	for name, tc := range map[string]struct {
		provider string
		pairs    []string
	}{
		"Vultr: only from Cloudflare":      {"vultr", []string{`"source":""`, `"source":"cloudflare"`}},
		"Vultr: guards nothing":            {"vultr", []string{`"firewall_group_id":"fw-1"`, `"firewall_group_id":""`, `"instance_count":1`, `"instance_count":0`}},
		"DigitalOcean: denies":             {"digitalocean", []string{`"action":"allow"`, `"action":"deny"`}},
		"DigitalOcean: guards nothing":     {"digitalocean", []string{`"tags":["web"],"inbound_rules"`, `"tags":[],"inbound_rules"`}},
		"Hetzner: guards nothing":          {"hetzner", []string{`{"type":"label_selector","applied_to_resources":[{"type":"server","server":{"id":55}}]}`, ``}},
		"Hetzner: no server has the label": {"hetzner", []string{`[{"type":"server","server":{"id":55}}]`, `[]`}},
		"AWS: guards nothing":              {"aws", []string{`<groupId>fw-1</groupId></item></groupSet>`, `<groupId>fw-2</groupId></item></groupSet>`}},
		"Google Cloud: another network": {"gcp", []string{
			`"networkInterfaces":[{`, `"networkInterfaces":[{"network":"https://www.googleapis.com/compute/v1/projects/shop/global/networks/default",`,
			`"direction":"INGRESS"`, `"direction":"INGRESS","network":"https://www.googleapis.com/compute/v1/projects/shop/global/networks/lab"`}},
		"Google Cloud: another service account": {"gcp", []string{`"direction":"INGRESS"`, `"direction":"INGRESS","targetServiceAccounts":["cache@shop.iam.gserviceaccount.com"]`}},
		"Google Cloud: a rule that goes first denies it": {"gcp", []string{`{"items":[{"id":"77",`,
			`{"items":[{"id":"78","name":"no-redis","direction":"INGRESS","priority":900,"sourceRanges":["0.0.0.0/0"],"denied":[{"IPProtocol":"tcp","ports":["6379"]}]},{"id":"77","priority":65534,`}},
	} {
		t.Run(name, func(t *testing.T) {
			pairs := append(tc.pairs, "{port}", "6379", "{from}", "0.0.0.0/0")
			if found := cloudFindings(t, readCloud(t, tc.provider, firewallAnswers[tc.provider], pairs...)); len(found) != 0 {
				t.Errorf("%s: %+v", found[0].Title, found[0].Evidence)
			}
		})
	}
	// Vultr writes a range with a colon. It was read as every port.
	found := cloudFindings(t, readCloud(t, "vultr", firewallAnswers["vultr"], "{port}", "6379:6380", "{from}", ""))
	if len(found) != 1 || found[0].Evidence["all_ports"] != false {
		t.Errorf("a range of two ports: %+v", found)
	}
}
