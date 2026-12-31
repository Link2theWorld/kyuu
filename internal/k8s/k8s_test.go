package k8s_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/k8s"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func writeTestFile(p, content string) error {
	return os.WriteFile(p, []byte(content), 0o600)
}

func TestK8sReadOnlyCollectorZeroSecretDataAndAllRules(t *testing.T) {
	refNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	poisonPlainSecret := "sk-live-PoisonKubernetesSecretValue999999"
	poisonB64Secret := base64.StdEncoding.EncodeToString([]byte("super-secret-postgres-db-password-123"))

	sawMetadataHeader := false
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("non-GET method %s", r.Method)
		}
		if r.Header.Get("Authorization") != "Bearer k3s-readonly-sa-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"items":[
			{
				"metadata":{"name":"hardened-web","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"hardened-web"}]},
				"spec":{
					"serviceAccountName":"web-sa",
					"securityContext":{"runAsNonRoot":true,"runAsUser":1000},
					"containers":[{"name":"web","image":"nginx:1.27","securityContext":{"privileged":false,"runAsNonRoot":true,"runAsUser":1000,"allowPrivilegeEscalation":false}}]
				}
			},
			{
				"metadata":{"name":"risky-agent","namespace":"prod"},
				"spec":{
					"serviceAccountName":"default",
					"hostNetwork":true,
					"hostPID":true,
					"volumes":[
						{"name":"dockersock","hostPath":{"path":"/var/run/docker.sock"}},
						{"name":"k3sdir","hostPath":{"path":"/var/lib/rancher/k3s"}},
						{"name":"dbsec","secret":{"secretName":"prod-db-creds"}}
					],
					"containers":[{
						"name":"agent",
						"image":"alpine:3.20",
						"securityContext":{"privileged":true,"runAsUser":0,"capabilities":{"add":["CAP_SYS_ADMIN","NET_ADMIN"]}},
						"volumeMounts":[{"name":"dbsec","mountPath":"/etc/db-creds"},{"name":"dockersock","mountPath":"/var/run/docker.sock"},{"name":"k3sdir","mountPath":"/k3s","readOnly":true}],
						"env":[{"name":"API_SECRET","valueFrom":{"secretKeyRef":{"name":"prod-api-keys","key":"token"}}}]
					}]
				}
			},
			{
				"metadata":{"name":"coredns-0","namespace":"kube-system"},
				"spec":{"containers":[{"name":"coredns","image":"rancher/mirrored-coredns","securityContext":{"runAsUser":0}}]}
			}
		]}`))
	})

	mux.HandleFunc("/apis/apps/v1/deployments", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":[
			{"metadata":{"name":"hardened-web","namespace":"prod"},"spec":{"replicas":2,"template":{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":1000},"containers":[{"name":"web"}]}}}}
		]}`))
	})
	mux.HandleFunc("/apis/apps/v1/daemonsets", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":[]}`))
	})
	mux.HandleFunc("/apis/apps/v1/statefulsets", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":[]}`))
	})

	mux.HandleFunc("/api/v1/services", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":[
			{
				"metadata":{"name":"redis-public","namespace":"prod"},
				"spec":{"type":"LoadBalancer","ports":[{"port":6379,"nodePort":31379}]},
				"status":{"loadBalancer":{"ingress":[{"ip":"203.0.113.99"}]}}
			},
			{
				"metadata":{"name":"grafana-tailscale","namespace":"prod","annotations":{"tailscale.com/expose":"true"}},
				"spec":{"type":"LoadBalancer","ports":[{"port":3000}]}
			},
			{
				"metadata":{"name":"postgres-internal","namespace":"prod","annotations":{"networking.gke.io/load-balancer-type":"Internal"}},
				"spec":{"type":"LoadBalancer","ports":[{"port":5432}]}
			}
		]}`))
	})

	mux.HandleFunc("/apis/networking.k8s.io/v1/ingresses", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":[
			{
				"metadata":{"name":"admin-ing","namespace":"prod","annotations":{}},
				"spec":{"ingressClassName":"traefik","rules":[{"host":"admin.acme.example","http":{"paths":[{"path":"/","backend":{"service":{"name":"admin-svc","port":{"number":8080}}}}]}}]}
			}
		]}`))
	})

	mux.HandleFunc("/apis/rbac.authorization.k8s.io/v1/clusterroles", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":[
			{"metadata":{"name":"custom-superuser"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}
		]}`))
	})

	mux.HandleFunc("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":[
			{
				"metadata":{"name":"system:masters-binding"},
				"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},
				"subjects":[{"kind":"Group","name":"system:masters"}]
			},
			{
				"metadata":{"name":"default-sa-cluster-admin"},
				"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},
				"subjects":[{"kind":"ServiceAccount","name":"default","namespace":"prod"}]
			},
			{
				"metadata":{"name":"custom-wildcard-binding"},
				"roleRef":{"kind":"ClusterRole","name":"custom-superuser"},
				"subjects":[{"kind":"ServiceAccount","name":"ci-deployer","namespace":"prod"}]
			}
		]}`))
	})

	mux.HandleFunc("/api/v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Accept"), "PartialObjectMetadataList") {
			sawMetadataHeader = true
		}
		// Return full Secret objects with poisoned data & stringData to prove zero raw secret values are read or stored!
		_, _ = w.Write([]byte(`{"items":[
			{
				"metadata":{"name":"prod-db-creds","namespace":"prod","creationTimestamp":"2026-06-01T00:00:00Z"},
				"type":"Opaque",
				"data":{"POSTGRES_PASSWORD":"` + poisonB64Secret + `"},
				"stringData":{"RAW_PASSWORD":"super-secret-postgres-db-password-123"}
			},
			{
				"metadata":{"name":"prod-api-keys","namespace":"prod","creationTimestamp":"2026-10-01T00:00:00Z"},
				"type":"Opaque",
				"stringData":{"API_KEY":"` + poisonPlainSecret + `"}
			}
		]}`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	vaultPath := filepath.Join(t.TempDir(), "vault.enc")
	vault, err := security.OpenVault(vaultPath, "k8s-test-pass", security.WithArgon2Params(security.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}))
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := vault.Set("k3s_sa_token", "k3s-readonly-sa-token"); err != nil {
		t.Fatalf("vault.Set: %v", err)
	}

	kubeconfigYAML := []byte(`
apiVersion: v1
kind: Config
current-context: k3s-prod
clusters:
  - name: k3s-prod
    cluster:
      server: ` + srv.URL + `
contexts:
  - name: k3s-prod
    context:
      cluster: k3s-prod
      user: kyuu-auditor
users:
  - name: kyuu-auditor
    user: {}
`)

	col := k8s.NewCollector(k8s.CollectorConfig{
		ClusterID:      "k3s-prod",
		KubeconfigYAML: kubeconfigYAML,
		Vault:          vault,
		TokenVaultRef:  "k3s_sa_token",
		HTTPClient:     srv.Client(),
		Now:            func() time.Time { return refNow },
	})

	facts, err := col.Collect(context.Background(), core.TargetConfig{ID: "k3s-prod"})
	if err != nil {
		t.Fatalf("k8s.Collector.Collect: %v", err)
	}
	if !sawMetadataHeader {
		t.Error("expected PartialObjectMetadataList Accept header on /api/v1/secrets")
	}

	rawFacts, _ := json.Marshal(facts)
	for _, secret := range []string{poisonPlainSecret, poisonB64Secret, "super-secret-postgres-db-password-123", "k3s-readonly-sa-token"} {
		if strings.Contains(string(rawFacts), secret) {
			t.Fatalf("CRITICAL: raw K8s Secret value %q leaked into collected facts", secret)
		}
	}

	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(facts, &cfg, refNow)

	// Verify k8s.secret_meta recorded names, ages, and pod mounts cleanly with zero secret values.
	secMeta := eval.FactsOfKind(k8s.FactKindK8sSecretMeta)
	if len(secMeta) != 2 {
		t.Fatalf("expected 2 k8s.secret_meta facts, got %d", len(secMeta))
	}

	reg := core.NewRegistry()
	if err := k8s.RegisterAll(reg); err != nil {
		t.Fatalf("k8s.RegisterAll: %v", err)
	}

	var findings []core.Finding
	for _, r := range reg.Rules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", r.ID(), err)
		}
		findings = append(findings, fs...)
	}

	byRule := make(map[string][]core.Finding)
	for _, f := range findings {
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Errorf("ValidateEvidence(%s) failed: %v", f.RuleID, err)
		}
		if strings.Contains(f.Asset.Name, "hardened-web") || strings.Contains(f.Asset.Name, "coredns") ||
			strings.Contains(f.Asset.Name, "grafana-tailscale") || strings.Contains(f.Asset.Name, "postgres-internal") {
			t.Fatalf("false positive triggered on hardened/system/tunnel-isolated K8s resource: %+v", f)
		}
		for _, txt := range []string{f.Title, f.Explanation, f.Remediation.Notes} {
			if strings.Contains(txt, "!") || strings.Contains(strings.ToLower(txt), "100%") || strings.Contains(strings.ToLower(txt), "guaranteed") {
				t.Errorf("copy violation on %s: %q", f.RuleID, txt)
			}
		}
		byRule[f.RuleID] = append(byRule[f.RuleID], f)
	}

	wantCounts := map[string]int{
		k8s.RuleK8sPrivilegedPod:         1,
		k8s.RuleK8sSensitiveHostPath:     1,
		k8s.RuleK8sHostNamespace:         1,
		k8s.RuleK8sDangerousCapabilities: 1,
		k8s.RuleK8sClusterAdminBinding:   2, // default-sa-cluster-admin (CRITICAL) + custom-wildcard-binding (HIGH)
		k8s.RuleK8sExposedMgmtService:    1, // redis-public LoadBalancer (CRITICAL)
	}
	for ruleID, want := range wantCounts {
		if got := len(byRule[ruleID]); got != want {
			t.Errorf("rule %s findings = %d, want %d: %+v", ruleID, got, want, byRule[ruleID])
		}
	}
}

// A service of a cluster is known by its port, or by its name where that says what it is.
func TestExposedServiceByName(t *testing.T) {
	reg := core.NewRegistry()
	if err := k8s.RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	rule := reg.Rules()[slices.IndexFunc(reg.Rules(), func(r core.Rule) bool { return r.ID() == k8s.RuleK8sExposedMgmtService })]
	for name, tc := range map[string]struct {
		port int
		want string
	}{
		"cache":        {6379, "K8s LoadBalancer exposes Redis (6379) · shop/cache"},
		"prod-mongo":   {443, "K8s LoadBalancer exposes MongoDB · shop/prod-mongo"},
		"jenkins":      {80, "K8s LoadBalancer exposes Jenkins · shop/jenkins"},
		"frontend":     {443, ""},
		"nginx-docker": {80, ""},
		"lms":          {443, ""},
		"gitlab":       {443, ""},
		"minio":        {9000, ""},
		"minio-panel":  {9001, "K8s LoadBalancer exposes MinIO · shop/minio-panel"},
	} {
		fact := core.NewFact("k8s", "cluster", k8s.FactKindK8sService, name, map[string]any{
			"cluster": "one", "namespace": "shop", "name": name, "service_type": "LoadBalancer", "ports": []int{tc.port},
		})
		found, err := rule.Evaluate(context.Background(), core.NewEvalContext([]core.Fact{fact}, nil, time.Now()))
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, f := range found {
			got += f.Title
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestK8sServiceAccountTokenFileAndRootEtcHostPathRules(t *testing.T) {
	saTokenFile := filepath.Join(t.TempDir(), "token")
	if err := writeTestFile(saTokenFile, "sa-file-bearer-token\n"); err != nil {
		t.Fatalf("write sa token: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sa-file-bearer-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/api/v1/pods" {
			_, _ = w.Write([]byte(`{"items":[{
				"metadata":{"name":"host-fs-pod","namespace":"apps"},
				"spec":{
					"volumes":[{"name":"rootvol","hostPath":{"path":"/"}},{"name":"etcvol","hostPath":{"path":"/etc"}}],
					"containers":[{"name":"c1","image":"busybox","volumeMounts":[{"name":"rootvol","mountPath":"/host"},{"name":"etcvol","mountPath":"/host-etc"}]}]
				}
			}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer srv.Close()

	col := k8s.NewCollector(k8s.CollectorConfig{
		ClusterID:               "k3s-edge",
		ServerURL:               srv.URL,
		ServiceAccountTokenPath: saTokenFile,
		HTTPClient:              srv.Client(),
	})
	facts, err := col.Collect(context.Background(), core.TargetConfig{ID: "k3s-edge"})
	if err != nil {
		t.Fatalf("Collect with ServiceAccountTokenPath: %v", err)
	}

	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(facts, &cfg, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	var findings []core.Finding
	for _, r := range k8s.DefaultRules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", r.ID(), err)
		}
		findings = append(findings, fs...)
	}
	if len(findings) != 1 || findings[0].RuleID != k8s.RuleK8sSensitiveHostPath || findings[0].Severity != core.RiskCritical {
		t.Fatalf("expected 1 CRITICAL sensitive_hostpath finding for / and /etc, got %+v", findings)
	}
}
