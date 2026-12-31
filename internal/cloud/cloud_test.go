package cloud_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func newTestVault(t *testing.T, entries map[string]string) *security.Vault {
	t.Helper()
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")
	fastParams := security.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
	v, err := security.OpenVault(vaultPath, "test-master-passphrase", security.WithArgon2Params(fastParams))
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	for k, val := range entries {
		if err := v.Set(k, val); err != nil {
			t.Fatalf("Vault.Set(%s): %v", k, err)
		}
	}
	return v
}

func assertCopyRulesAndNoSecrets(t *testing.T, findings []core.Finding, forbiddenSubstrings ...string) {
	t.Helper()
	for _, f := range findings {
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Errorf("ValidateEvidence(%s / %s) failed: %v (evidence=%+v)", f.RuleID, f.Asset.ID, err, f.Evidence)
		}
		rawJSON, _ := json.Marshal(f)
		serialized := string(rawJSON)
		if strings.Contains(serialized, "[REDACTED") {
			t.Errorf("unexpected secret redaction fallback triggered in finding %s (%s): %s", f.RuleID, f.Asset.ID, serialized)
		}
		for _, secret := range forbiddenSubstrings {
			if secret != "" && strings.Contains(serialized, secret) {
				t.Errorf("CRITICAL: raw secret or unmasked credential %q leaked in finding %s", secret, f.RuleID)
			}
		}
		for _, text := range []string{f.Title, f.Explanation, f.Remediation.Notes} {
			if strings.Contains(text, "!") {
				t.Errorf("violation ('!' prohibited) in %s: %q", f.RuleID, text)
			}
			lower := strings.ToLower(text)
			if strings.Contains(lower, "100%") || strings.Contains(lower, "guaranteed") {
				t.Errorf("violation (100%%/guaranteed prohibited) in %s: %q", f.RuleID, text)
			}
		}
		if len(f.Title) > 72 {
			t.Errorf("title length > 72 (%d) on %s: %q", len(f.Title), f.RuleID, f.Title)
		}
		// The fix of a host says why it has no commands.
		if f.Remediation.TemplateID == "" || len(f.Remediation.Commands)+len(f.Remediation.Before) == 0 {
			t.Errorf("missing deterministic RemediationPlan on %s (%s)", f.RuleID, f.Asset.ID)
		}
	}
}

func TestAWSCollectorSigV4ZeroSecretAndStaleIAMRules(t *testing.T) {
	refNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	poisonSecret := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	rawAWSKey95d := "AKIAIOSFODNN7STALE95"
	rawAWSKey195d := "AKIAIOSFODNN7CRIT195"
	rawAWSKeyFresh := "AKIAIOSFODNN7FRESH10"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("AWS collector used non-GET method: %s", r.Method)
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAREADONLYAUDITOR/") {
			t.Errorf("missing or invalid SigV4 Authorization header: %q", auth)
		}

		switch r.URL.Query().Get("Action") {
		case "DescribeAddresses":
			_, _ = w.Write([]byte(`<DescribeAddressesResponse><addressesSet><item><allocationId>eipalloc-01</allocationId><publicIp>198.51.100.10</publicIp><instanceId>i-prod01</instanceId></item></addressesSet></DescribeAddressesResponse>`))
		case "DescribeInstances":
			_, _ = w.Write([]byte(`<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-prod01</instanceId><ipAddress>198.51.100.10</ipAddress><groupSet><item><groupId>sg-open-db</groupId></item></groupSet></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`))
		case "DescribeSecurityGroups":
			_, _ = w.Write([]byte(`<DescribeSecurityGroupsResponse><securityGroupInfo><item>
				<groupId>sg-open-db</groupId><groupName>prod-db-sg</groupName><vpcId>vpc-1</vpcId>
				<ipPermissions>
					<item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>
					<item><ipProtocol>tcp</ipProtocol><fromPort>5432</fromPort><toPort>5432</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>
				</ipPermissions>
				<ipPermissionsEgress>
					<item><ipProtocol>-1</ipProtocol><fromPort>0</fromPort><toPort>0</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>
				</ipPermissionsEgress>
			</item></securityGroupInfo></DescribeSecurityGroupsResponse>`))
		case "ListOpenIDConnectProviders":
			_, _ = w.Write([]byte(`{"OpenIDConnectProviderList":[]}`))
		case "ListRoles":
			_, _ = w.Write([]byte(`{"Roles":[{"RoleName":"ec2-role","AssumeRolePolicyDocument":"{\"Statement\":[{\"Action\":\"sts:AssumeRole\"}]}"}]}`))
		case "ListUsers":
			_, _ = w.Write([]byte(`{"Users":[
				{"UserName":"ops-admin","Email":"ops-admin@acme.example","ConsoleAccess":true},
				{"UserName":"ci-bot","Email":"ci-bot@acme.example","ConsoleAccess":false}
			]}`))
		case "GetAccountAuthorizationDetails":
			_, _ = w.Write([]byte(`<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><UserDetailList><member><UserName>ops-admin</UserName><AttachedManagedPolicies><member>
				<PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member></AttachedManagedPolicies></member></UserDetailList></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`))
		case "GetLoginProfile":
			if r.URL.Query().Get("UserName") != "ops-admin" {
				w.WriteHeader(http.StatusNotFound)
			}
		case "ListMFADevices":
			// ops-admin has NO MFA devices!
			_, _ = w.Write([]byte(`{"MFADevices":[]}`))
		case "ListAccessKeys":
			user := r.URL.Query().Get("UserName")
			if user == "ops-admin" {
				// Inject poison SecretAccessKey field in upstream JSON to verify collector discards it completely.
				_, _ = w.Write([]byte(`{"AccessKeyMetadata":[
					{"UserName":"ops-admin","AccessKeyId":"` + rawAWSKey195d + `","SecretAccessKey":"` + poisonSecret + `","Status":"Active","CreateDate":"2026-05-27T00:00:00Z"},
					{"UserName":"ops-admin","AccessKeyId":"` + rawAWSKeyFresh + `","Status":"Active","CreateDate":"2026-11-28T00:00:00Z"}
				]}`))
			} else {
				_, _ = w.Write([]byte(`{"AccessKeyMetadata":[
					{"UserName":"ci-bot","AccessKeyId":"` + rawAWSKey95d + `","SecretAccessKey":"` + poisonSecret + `","Status":"Active","CreateDate":"2026-09-04T00:00:00Z"}
				]}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	vault := newTestVault(t, map[string]string{
		"aws_ro_ak": "AKIAREADONLYAUDITOR",
		"aws_ro_sk": "readonly-auditor-signing-secret-key",
	})

	col := cloud.NewAWSCollector(cloud.AWSCollectorConfig{
		AccountID:           "123456789012",
		Region:              "us-east-1",
		EC2BaseURL:          srv.URL,
		IAMBaseURL:          srv.URL,
		Vault:               vault,
		AccessKeyIDVaultRef: "aws_ro_ak",
		SecretKeyVaultRef:   "aws_ro_sk",
		HTTPClient:          srv.Client(),
		Now:                 func() time.Time { return refNow },
	})

	// Missing vault check
	badCol := cloud.NewAWSCollector(cloud.AWSCollectorConfig{AccessKeyIDVaultRef: "aws_ro_ak", SecretKeyVaultRef: "aws_ro_sk"})
	if _, err := badCol.Collect(context.Background(), core.TargetConfig{}); err == nil {
		t.Fatal("expected error when Vault is nil")
	}

	facts, err := col.Collect(context.Background(), core.TargetConfig{ID: "aws-prod"})
	if err != nil {
		t.Fatalf("AWSCollector.Collect: %v", err)
	}
	rawFactsJSON, _ := json.Marshal(facts)
	for _, secret := range []string{poisonSecret, rawAWSKey95d, rawAWSKey195d, rawAWSKeyFresh, "readonly-auditor-signing-secret-key"} {
		if strings.Contains(string(rawFactsJSON), secret) {
			t.Fatalf("raw secret or unmasked AKIA key %q leaked into facts", secret)
		}
	}

	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(facts, &cfg, refNow)

	var findings []core.Finding
	for _, r := range cloud.CloudRules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("rule %s: %v", r.ID(), err)
		}
		findings = append(findings, fs...)
	}

	findings = writePlans(t, findings, facts)
	assertCopyRulesAndNoSecrets(t, findings, poisonSecret, rawAWSKey95d, rawAWSKey195d, rawAWSKeyFresh)

	byRule := make(map[string][]core.Finding)
	for _, f := range findings {
		byRule[f.RuleID] = append(byRule[f.RuleID], f)
	}

	// 195d and 95d keys are reported, the 10d key is not. The one of an administrator weighs more.
	stale := byRule[cloud.RuleCloudIAMStaleAccessKey]
	if len(stale) != 2 {
		t.Fatalf("expected 2 stale IAM key findings (>90d), got %d: %+v", len(stale), stale)
	}
	sevByUser := map[string]core.RiskLevel{}
	for _, sf := range stale {
		sevByUser[sf.Asset.Name] = sf.Severity
	}
	if sevByUser["ops-admin"] != core.RiskHigh {
		t.Errorf("195d IAM key of an administrator: severity = %s, want HIGH", sevByUser["ops-admin"])
	}
	if sevByUser["ci-bot"] != core.RiskMedium {
		t.Errorf("95d IAM key severity = %s, want MEDIUM", sevByUser["ci-bot"])
	}

	if len(byRule[cloud.RuleCloudIAMPrivilegedMissingMFA]) != 1 {
		t.Errorf("expected 1 privileged console user missing MFA finding, got %d", len(byRule[cloud.RuleCloudIAMPrivilegedMissingMFA]))
	}
	if len(byRule[cloud.RuleCloudSGUnrestrictedMgmtPort]) != 1 || byRule[cloud.RuleCloudSGUnrestrictedMgmtPort][0].Severity != core.RiskHigh {
		t.Errorf("expected 1 HIGH unrestricted SG mgmt/DB finding, got %+v", byRule[cloud.RuleCloudSGUnrestrictedMgmtPort])
	}
}

func TestMultiCloudProvidersHetznerDOVultrAndGCP(t *testing.T) {
	refNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	poisonGCPPrivateKey := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC_POISON_PRIVATE_KEY_DATA"

	mux := http.NewServeMux()
	// Hetzner
	mux.HandleFunc("/hetzner/firewalls", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"firewalls":[{"id":101,"name":"hz-edge","applied_to":[{"type":"server","server":{"id":555}}],"rules":[
			{"direction":"in","protocol":"tcp","port":"22","source_ips":["0.0.0.0/0","::/0"]},
			{"direction":"out","protocol":"tcp","port":"any","destination_ips":["0.0.0.0/0"]}
		]}]}`))
	})
	mux.HandleFunc("/hetzner/servers", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"servers":[{"id":555,"name":"hz-vps-1","datacenter":{"name":"fsn1"},"public_net":{"ipv4":{"ip":"203.0.113.55","blocked":false}}}]}`))
	})
	mux.HandleFunc("/hetzner/primary_ips", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"primary_ips":[]}`))
	})

	// DigitalOcean
	mux.HandleFunc("/do/firewalls", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"firewalls":[{"id":"dofw-1","name":"do-redis-fw","droplet_ids":[777],
			"inbound_rules":[{"protocol":"tcp","ports":"6379","sources":{"addresses":["0.0.0.0/0"]}}],
			"outbound_rules":[{"protocol":"tcp","ports":"all","destinations":{"addresses":["0.0.0.0/0"]}}]
		}]}`))
	})
	mux.HandleFunc("/do/droplets", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"droplets":[{"id":777,"name":"do-app-1","region":{"slug":"nyc3"},"networks":{"v4":[{"ip_address":"198.51.100.77","type":"public"}]}}]}`))
	})
	mux.HandleFunc("/do/reserved_ips", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"reserved_ips":[]}`))
	})

	// Vultr
	mux.HandleFunc("/vultr/instances", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"instances":[{"id":"v-inst-1","label":"vultr-node","region":"ewr","main_ip":"192.0.2.88","firewall_group_id":"vfg-1"}]}`))
	})
	mux.HandleFunc("/vultr/reserved-ips", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"reserved_ips":[]}`))
	})
	mux.HandleFunc("/vultr/firewalls", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"firewall_groups":[{"id":"vfg-1","description":"vultr-sg","instance_count":1}]}`))
	})
	mux.HandleFunc("/vultr/firewalls/vfg-1/rules", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"firewall_rules":[{"id":1,"action":"accept","protocol":"tcp","port":"3000","subnet":"0.0.0.0","subnet_size":0,"ip_type":"v4"}]}`))
	})

	// GCP
	mux.HandleFunc("/gcp-compute/projects/acme-prod/aggregated/instances", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":{"zones/us-central1-a":{"instances":[{"id":"9001","name":"gce-db","networkInterfaces":[{"accessConfigs":[{"natIP":"34.120.0.10"}]}],"tags":{"items":["db"]}}]}}}`))
	})
	mux.HandleFunc("/gcp-compute/projects/acme-prod/global/firewalls", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":[{"id":"fw-gcp-1","name":"allow-mysql-world","direction":"INGRESS","disabled":false,"sourceRanges":["0.0.0.0/0"],"targetTags":["db"],"allowed":[{"IPProtocol":"tcp","ports":["3306"]}]}]}`))
	})
	mux.HandleFunc("/gcp-iam/projects/acme-prod/locations/global/workloadIdentityPools", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"workloadIdentityPools":[{"name":"projects/123/locations/global/workloadIdentityPools/github-actions","state":"ACTIVE","disabled":false}]}`))
	})
	mux.HandleFunc("/gcp-iam/projects/acme-prod/serviceAccounts", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"accounts":[{"name":"projects/acme-prod/serviceAccounts/deployer@acme-prod.iam.gserviceaccount.com","email":"deployer@acme-prod.iam.gserviceaccount.com","disabled":false}]}`))
	})
	mux.HandleFunc("/gcp-iam/projects/acme-prod/serviceAccounts/deployer@acme-prod.iam.gserviceaccount.com/keys", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[{"name":"projects/acme-prod/serviceAccounts/deployer@acme-prod.iam.gserviceaccount.com/keys/9f8e7d6c5b4a3210","keyType":"USER_MANAGED","validAfterTime":"2026-04-01T00:00:00Z","privateKeyData":"` + poisonGCPPrivateKey + `"}]}`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	vault := newTestVault(t, map[string]string{"ro_tok": "cloud-readonly-token"})

	collectors := []core.Collector{
		cloud.NewHetznerCollector(cloud.HetznerCollectorConfig{ProjectID: "hz-1", BaseURL: srv.URL + "/hetzner", Vault: vault, TokenVaultRef: "ro_tok", HTTPClient: srv.Client()}),
		cloud.NewDigitalOceanCollector(cloud.DigitalOceanCollectorConfig{AccountID: "do-1", BaseURL: srv.URL + "/do", Vault: vault, TokenVaultRef: "ro_tok", HTTPClient: srv.Client()}),
		cloud.NewVultrCollector(cloud.VultrCollectorConfig{AccountID: "vu-1", BaseURL: srv.URL + "/vultr", Vault: vault, TokenVaultRef: "ro_tok", HTTPClient: srv.Client()}),
		cloud.NewGCPCollector(cloud.GCPCollectorConfig{
			ProjectID:      "acme-prod",
			ComputeBaseURL: srv.URL + "/gcp-compute",
			IAMBaseURL:     srv.URL + "/gcp-iam",
			Vault:          vault,
			TokenVaultRef:  "ro_tok",
			HTTPClient:     srv.Client(),
			Now:            func() time.Time { return refNow },
		}),
	}

	var allFacts []core.Fact
	for _, col := range collectors {
		fs, err := col.Collect(context.Background(), core.TargetConfig{})
		if err != nil {
			t.Fatalf("%s.Collect failed: %v", col.ID(), err)
		}
		allFacts = append(allFacts, fs...)
	}

	rawFacts, _ := json.Marshal(allFacts)
	if strings.Contains(string(rawFacts), poisonGCPPrivateKey) {
		t.Fatal("CRITICAL: GCP privateKeyData leaked into facts")
	}

	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(allFacts, &cfg, refNow)

	if len(eval.FactsOfKind(cloud.FactKindCloudPublicIP)) != 4 {
		t.Errorf("expected 4 public IP facts across Hetzner/DO/Vultr/GCP, got %d", len(eval.FactsOfKind(cloud.FactKindCloudPublicIP)))
	}

	var findings []core.Finding
	for _, r := range cloud.CloudRules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", r.ID(), err)
		}
		findings = append(findings, fs...)
	}
	findings = writePlans(t, findings, allFacts)
	assertCopyRulesAndNoSecrets(t, findings, poisonGCPPrivateKey)

	sgMgmtCount, sgOpenCount := 0, 0
	gcpStaleKeyFound := false
	for _, f := range findings {
		if f.RuleID == cloud.RuleCloudSGUnrestrictedMgmtPort {
			sgMgmtCount++
		}
		if f.RuleID == cloud.RuleCloudSGOpenPort {
			sgOpenCount++
		}
		if f.RuleID == cloud.RuleCloudIAMStaleAccessKey && strings.Contains(f.Asset.ID, "gcp:") {
			gcpStaleKeyFound = true
		}
	}
	if sgMgmtCount != 3 || sgOpenCount != 1 {
		t.Errorf("expected 3 open ports of owners (Hetzner/DO/GCP) and port 3000 at Vultr, got %d and %d", sgMgmtCount, sgOpenCount)
	}
	if !gcpStaleKeyFound {
		t.Errorf("expected stale GCP service account key (>90d) finding")
	}
}

func TestOrgAndIdPCrossSourceCorrelationAndOrphanSSHIntegration(t *testing.T) {
	refNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	carolActiveKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuActiveOrgMemberCarolKey000000000000001 carol@acme.example"
	daveSuspendedKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuSuspendedOrgMemberDaveKey0000000000002 dave@acme.example"
	bobWorkspaceKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuOffboardedWorkspaceBobKey0000000000003 bob@acme.example"
	rwDeployKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuReadWriteDeployKey0000000000000000004 ci-rw"
	roDeployKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuReadOnlyDeployKey00000000000000000005 ci-ro"

	mux := http.NewServeMux()
	// GitHub Org endpoints
	mux.HandleFunc("/gh/orgs/acme/members", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Query().Get("role") == "admin":
			_, _ = w.Write([]byte(`[{"login":"carol"}]`))
		case r.URL.Query().Get("filter") == "2fa_disabled":
			_, _ = w.Write([]byte(`[{"login":"carol"}]`))
		default:
			_, _ = w.Write([]byte(`[
				{"login":"carol","email":"carol@acme.example","role":"admin","state":"active"},
				{"login":"dave","email":"dave@acme.example","role":"member","state":"suspended"}
			]`))
		}
	})
	mux.HandleFunc("/gh/users/carol/keys", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"id":1,"key":"` + carolActiveKey + `"}]`))
	})
	mux.HandleFunc("/gh/users/dave/keys", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"id":2,"key":"` + daveSuspendedKey + `"}]`))
	})
	mux.HandleFunc("/gh/orgs/acme/outside_collaborators", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("filter") == "2fa_disabled" {
			_, _ = w.Write([]byte(`[{"login":"ext-contractor"}]`))
			return
		}
		_, _ = w.Write([]byte(`[{"login":"ext-contractor"}]`))
	})
	mux.HandleFunc("/gh/orgs/acme/repos", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"name":"payments","full_name":"acme/payments","archived":false}]`))
	})
	mux.HandleFunc("/gh/repos/acme/payments/keys", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[
			{"id":11,"title":"rw-prod-deploy","key":"` + rwDeployKey + `","read_only":false},
			{"id":12,"title":"ro-mirror","key":"` + roDeployKey + `","read_only":true}
		]`))
	})

	// GitLab Group endpoints
	mux.HandleFunc("/gl/groups/acme-gl/members/all", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"id":201,"username":"gl-owner","access_level":50,"state":"active","two_factor_enabled":false}]`))
	})
	mux.HandleFunc("/gl/users/201/keys", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/gl/groups/acme-gl/projects", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"id":301,"name":"core","path_with_namespace":"acme-gl/core","archived":false}]`))
	})
	mux.HandleFunc("/gl/projects/301/deploy_keys", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"id":33,"title":"gl-rw-key","key":"` + rwDeployKey + `","can_push":true}]`))
	})

	// Google Workspace Directory
	mux.HandleFunc("/gws/admin/directory/v1/users", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pageToken") == "" {
			_, _ = w.Write([]byte(`{"kind":"admin#directory#users","nextPageToken":"more==","users":[{"id":"g2","primaryEmail":"superadmin@acme.example","suspended":false,"archived":false,"isAdmin":true,"isDelegatedAdmin":false,"isEnrolledIn2Sv":false,"isEnforcedIn2Sv":false}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"kind":"admin#directory#users","users":[{"id":"g1","primaryEmail":"bob@acme.example","suspended":true,"suspensionReason":"ADMIN","isAdmin":false,"isEnrolledIn2Sv":true,"sshPublicKeys":[{"key":"` + bobWorkspaceKey + `"}]}]}`))
	})

	// Microsoft Entra ID
	mux.HandleFunc("/entra/users", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("$skiptoken") != "" {
			_, _ = w.Write([]byte(`{"value":[{"id":"e1","userPrincipalName":"erin@acme.example","mail":"erin@acme.example","mailNickname":"erin","accountEnabled":false}]}`))
			return
		}
		// Graph leaves out what $select does not name.
		if !strings.Contains(r.URL.Query().Get("$select"), "accountEnabled") {
			t.Errorf("query %s", r.URL.RawQuery)
		}
		_, _ = fmt.Fprintf(w, `{"@odata.nextLink":"http://%s/entra/users?$skiptoken=x","value":[{"id":"e2","userPrincipalName":"globaladmin@acme.example","mail":"globaladmin@acme.example","mailNickname":"globaladmin","accountEnabled":true}]}`, r.Host)
	})
	mux.HandleFunc("/entra/directory/deletedItems/microsoft.graph.user", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"value":[{"id":"e9","userPrincipalName":"e9globaladmin@acme.example","mail":null,"mailNickname":"globaladmin"},{"id":"e8","userPrincipalName":"e8henry@acme.example","mail":null,"mailNickname":"henry"}]}`))
	})
	mux.HandleFunc("/entra/directoryRoles", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"value":[{"id":"r1","displayName":"Global Administrator","roleTemplateId":"t1"},{"id":"r2","displayName":"Directory Readers","roleTemplateId":"t2"}]}`))
	})
	mux.HandleFunc("/entra/directoryRoles/r1/members", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"value":[{"@odata.type":"#microsoft.graph.user","id":"e2","userPrincipalName":"globaladmin@acme.example"}]}`))
	})
	mux.HandleFunc("/entra/reports/authenticationMethods/userRegistrationDetails", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"value":[{"id":"e2","userPrincipalName":"globaladmin@acme.example","isAdmin":true,"isMfaRegistered":false,"isMfaCapable":false,"methodsRegistered":[],"userType":"member"}]}`))
	})

	// Okta
	mux.HandleFunc("/okta/api/v1/users", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("filter"), "DEPROVISIONED") {
			_, _ = w.Write([]byte(`[{"id":"o1","status":"DEPROVISIONED","profile":{"login":"frank@acme.example","email":"frank@acme.example"}}]`))
			return
		}
		if r.URL.Query().Get("after") == "" {
			w.Header().Add("Link", fmt.Sprintf(`<http://%s/okta/api/v1/users?limit=200>; rel="self"`, r.Host))
			w.Header().Add("Link", fmt.Sprintf(`<http://%s/okta/api/v1/users?after=o3&limit=200>; rel="next"`, r.Host))
			_, _ = w.Write([]byte(`[{"id":"o3","status":"ACTIVE","profile":{"login":"grace@acme.example","email":"grace@acme.example"}}]`))
			return
		}
		_, _ = w.Write([]byte(`[{"id":"o2","status":"ACTIVE","profile":{"login":"okta-admin@acme.example","email":"okta-admin@acme.example"}}]`))
	})
	mux.HandleFunc("/okta/api/v1/iam/assignees/users", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	mux.HandleFunc("/okta/api/v1/users/o2/roles", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"ra1","label":"Super Administrator","type":"SUPER_ADMIN","status":"ACTIVE","assignmentType":"GROUP"}]`))
	})
	mux.HandleFunc("/okta/api/v1/users/o2/factors", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[]`)) // zero MFA factors enrolled!
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	vault := newTestVault(t, map[string]string{"idp_tok": "readonly-idp-token"})

	cols := []core.Collector{
		cloud.NewGitHubOrgCollector(cloud.GitHubOrgCollectorConfig{Org: "acme", APIBaseURL: srv.URL + "/gh", Vault: vault, TokenVaultRef: "idp_tok", HTTPClient: srv.Client()}),
		cloud.NewGitLabGroupCollector(cloud.GitLabGroupCollectorConfig{Group: "acme-gl", APIBaseURL: srv.URL + "/gl", Vault: vault, TokenVaultRef: "idp_tok", HTTPClient: srv.Client()}),
		cloud.NewGoogleWorkspaceCollector(cloud.GoogleWorkspaceCollectorConfig{Domain: "acme.example", BaseURL: srv.URL + "/gws", Vault: vault, TokenVaultRef: "idp_tok", HTTPClient: srv.Client()}),
		cloud.NewEntraIDCollector(cloud.EntraIDCollectorConfig{TenantID: "t-1", BaseURL: srv.URL + "/entra", Vault: vault, TokenVaultRef: "idp_tok", HTTPClient: srv.Client()}),
		cloud.NewOktaCollector(cloud.OktaCollectorConfig{BaseURL: srv.URL + "/okta", Vault: vault, TokenVaultRef: "idp_tok", HTTPClient: srv.Client()}),
	}

	var facts []core.Fact
	for _, c := range cols {
		fs, err := c.Collect(context.Background(), core.TargetConfig{})
		if err != nil {
			t.Fatalf("%s.Collect failed: %v", c.ID(), err)
		}
		facts = append(facts, fs...)
	}
	// Somebody who works here has the name of a deleted account.
	left := map[string]bool{}
	for _, f := range facts {
		if gone, _ := f.Data["offboarded"].(bool); gone && f.Data["provider"] == "entra_id" {
			left[fmt.Sprint(f.Data["username"])] = true
		}
	}
	if len(left) != 2 || !left["erin"] || !left["henry"] {
		t.Fatalf("Entra ID accounts of people who left: %v", left)
	}

	// Host facts on host-prod-01:
	// - Public SSH on 0.0.0.0:22
	// - Active org member carol's SSH key -> MUST NOT be flagged as orphan SSH key!
	// - Suspended Workspace user bob's SSH key on root-equivalent docker user "deploy" -> MUST trigger offboarded_user_active_credential CRITICAL!
	// - Disabled Entra user erin's active Linux account -> MUST trigger offboarded_user_active_credential!
	// - Deprovisioned Okta user frank's active privileged AWS IAM key -> MUST trigger offboarded_user_active_credential CRITICAL!
	facts = append(facts,
		core.NewFact("test", "host-prod-01", "host.meta", "host-prod-01", map[string]any{"host_id": "host-prod-01"}),
		core.NewFact("test", "host-prod-01", "host.socket", "ssh-22", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 22, "process": "sshd", "firewall_allowed": true, "external_verified": true,
		}),
		core.NewFact("test", "host-prod-01", "host.user", "carol", map[string]any{
			"username": "carol", "uid": 1001, "groups": []string{"sudo"}, "interactive_shell": true, "last_login_at": "2026-12-08T10:00:00Z",
		}),
		core.NewFact("test", "host-prod-01", "host.authorized_key", "carol-key", map[string]any{
			"username": "carol", "public_key": carolActiveKey,
		}),
		core.NewFact("test", "host-prod-01", "host.user", "deploy", map[string]any{
			"username": "deploy", "uid": 1002, "groups": []string{"docker"}, "interactive_shell": true, "last_login_at": "2026-12-07T10:00:00Z",
		}),
		core.NewFact("test", "host-prod-01", "host.authorized_key", "deploy-bob-key", map[string]any{
			"username": "deploy", "public_key": bobWorkspaceKey, "comment": "bob@acme.example",
		}),
		// Somebody else, whose address ends like that of bob -> no finding.
		core.NewFact("test", "host-prod-01", "host.authorized_key", "deploy-jimbob-key", map[string]any{
			"username": "deploy", "fingerprint": "SHA256:jimbob", "comment": "jimbob@acme.example",
		}),
		// A closed mailbox and an account of a program with the same name -> no finding.
		core.NewFact("idp.okta", "okta", cloud.FactKindIdPUser, "monitoring", map[string]any{
			"provider": "okta", "email": "monitoring@acme.example", "status": "deprovisioned", "offboarded": true,
		}),
		core.NewFact("test", "host-prod-01", "host.user", "monitoring", map[string]any{
			"username": "monitoring", "uid": 1004, "groups": []string{"monitoring"}, "interactive_shell": true,
		}),
		core.NewFact("test", "host-prod-01", "host.user", "erin", map[string]any{
			"username": "erin", "uid": 1003, "groups": []string{"erin"}, "interactive_shell": true, "last_login_at": "2026-12-01T10:00:00Z",
		}),
		core.NewFact("test", "host-prod-01", "host.sudoer", "erin", map[string]any{
			"principal": "erin", "nopasswd": true, "commands": []string{"/usr/bin/systemctl restart web"},
		}),
		core.NewFact("cloud.aws", "aws:123456789012", cloud.FactKindCloudIAMAccessKey, "frank-key", map[string]any{
			"provider":        "aws",
			"account_id":      "123456789012",
			"username":        "frank",
			"email":           "frank@acme.example",
			"key_id":          "AKIA...FRNK",
			"key_fingerprint": cloud.KeyIDFingerprint("AKIAFRANKKEY00000001"),
			"active":          true,
			"age_days":        45,
			"privileged":      true,
		}),
		core.NewFact("cloud.aws", "aws:123456789012", cloud.FactKindCloudIAMUser, "dave-console", map[string]any{
			"provider":       "aws",
			"account_id":     "123456789012",
			"username":       "dave",
			"email":          "dave@acme.example",
			"active":         true,
			"console_access": true,
			"privileged":     false,
			"mfa_enabled":    true,
		}),
	)

	reg := core.NewRegistry()
	if err := identity.RegisterRules(reg); err != nil {
		t.Fatalf("identity.RegisterRules: %v", err)
	}
	if err := cloud.RegisterAll(reg); err != nil {
		t.Fatalf("cloud.RegisterAll: %v", err)
	}

	cfg := core.DefaultConfig()
	cfg.ExternalView.Mode = core.ExternalViewExternalProbe
	eval := core.NewEvalContext(facts, &cfg, refNow)

	var findings []core.Finding
	for _, r := range reg.Rules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", r.ID(), err)
		}
		findings = append(findings, fs...)
	}
	findings = remediation.AttachRemediations(reg, findings, facts)

	assertCopyRulesAndNoSecrets(t, findings, "readonly-idp-token")

	var offboardedFindings []core.Finding
	admin2FACount := 0
	rwDeployCount := 0
	idpMFACount := 0

	for _, f := range findings {
		// Verify active GitHub Org member carol's SSH key was NOT flagged as an orphan SSH key!
		if (f.RuleID == identity.RuleOrphanSSHKey || f.RuleID == identity.RuleOrphanSSHKeyPrivileged) && f.Asset.Name == "carol" {
			t.Fatalf("active GitHub Org member carol was falsely flagged as orphan SSH key: %+v", f)
		}
		switch f.RuleID {
		case cloud.RuleOrgAdmin2FADisabled:
			admin2FACount++
		case cloud.RuleOrgDeployKeyReadWrite:
			rwDeployCount++
			if f.Asset.Scope != core.AssetScopeRepo {
				t.Errorf("deploy key finding scope = %s, want repo", f.Asset.Scope)
			}
		case cloud.RuleIdPPrivilegedMFADisabled:
			idpMFACount++
		case cloud.RuleOffboardedUserActiveCred:
			offboardedFindings = append(offboardedFindings, f)
			if len(f.AttackPath) < 3 {
				t.Errorf("expected deterministic multi-hop AttackPath on %s, got %+v", f.Asset.ID, f.AttackPath)
			}
		}
	}

	if admin2FACount != 2 { // carol (GitHub) + gl-owner (GitLab)
		t.Errorf("admin2FACount = %d, want 2", admin2FACount)
	}
	if rwDeployCount != 2 { // acme/payments rw key + acme-gl/core rw key (ro-mirror ignored)
		t.Errorf("rwDeployCount = %d, want 2", rwDeployCount)
	}
	if idpMFACount != 3 { // superadmin (Workspace), globaladmin (Entra), okta-admin (Okta)
		t.Errorf("idpMFACount = %d, want 3", idpMFACount)
	}
	if len(offboardedFindings) != 4 { // bob (SSH key on deploy), erin (Linux user), frank (AWS IAM key), dave (AWS console user)
		t.Fatalf("expected 4 cross-source offboarded active credential findings, got %d: %+v", len(offboardedFindings), offboardedFindings)
	}
	// The fixes of the host leave the other keys alone and somebody a way in.
	for _, f := range offboardedFindings {
		want, ok := map[string]string{"deploy": remediation.TemplateID01RemoveOrphanSSHKey, "erin": remediation.TemplateID03DisableLegacyAccount}[f.Asset.Name]
		if ok && (f.Remediation.TemplateID != want || len(f.Remediation.Commands) > 0) {
			t.Errorf("%s: %s with %q, want the commands of %s", f.Title, f.Remediation.TemplateID, f.Remediation.Commands, want)
		}
		if f.Asset.Name == "erin" && f.Impact != core.ImpactServiceCompromise {
			t.Errorf("one command without a password: impact %s", f.Impact)
		}
	}
}
