package k8s

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	// CollectorIDK8s is the plugin ID for the read-only K3s / Kubernetes REST API collector.
	CollectorIDK8s = "k8s.cluster"

	// Canonical Fact.Kind names emitted by the Kubernetes read-only collector.
	FactKindK8sPod                = "k8s.pod"
	FactKindK8sWorkload           = "k8s.workload"
	FactKindK8sService            = "k8s.service"
	FactKindK8sIngress            = "k8s.ingress"
	FactKindK8sClusterRoleBinding = "k8s.cluster_role_binding"
	FactKindK8sSecretMeta         = "k8s.secret_meta"

	maxK8sResponseBytes = 8 << 20 // 8 MiB per list endpoint
)

// CollectorConfig configures read-only access to a K3s or lightweight Kubernetes API server.
type CollectorConfig struct {
	ClusterID               string
	ServerURL               string
	Vault                   *security.Vault
	TokenVaultRef           string
	ServiceAccountTokenPath string
	CACertPath              string
	KubeconfigPath          string
	KubeconfigYAML          []byte
	HTTPClient              *http.Client
	Now                     func() time.Time
}

// Collector performs strictly read-only HTTP GET calls against a K3s or Kubernetes cluster.
// Secret data and stringData payloads are never requested or unmarshaled.
type Collector struct {
	cfg CollectorConfig
}

// NewCollector constructs a read-only Kubernetes Collector with safe defaults.
func NewCollector(cfg CollectorConfig) *Collector {
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Collector{cfg: cfg}
}

func (c *Collector) ID() string { return CollectorIDK8s }

type resolvedK8sEndpoint struct {
	serverURL   string
	bearerToken string
	client      *http.Client
}

type kubeconfigFile struct {
	CurrentContext string `yaml:"current-context"`
	Clusters       []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			Server                   string `yaml:"server"`
			CertificateAuthority     string `yaml:"certificate-authority"`
			CertificateAuthorityData string `yaml:"certificate-authority-data"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
	Users []struct {
		Name string `yaml:"name"`
		User struct {
			Token     string `yaml:"token"`
			TokenFile string `yaml:"tokenFile"`
		} `yaml:"user"`
	} `yaml:"users"`
}

func (c *Collector) resolveEndpoint() (resolvedK8sEndpoint, error) {
	serverURL := strings.TrimRight(strings.TrimSpace(c.cfg.ServerURL), "/")
	var bearerToken string
	var caPEM []byte

	// 1. Optional kubeconfig YAML / file resolution.
	var rawKC []byte
	if len(c.cfg.KubeconfigYAML) > 0 {
		rawKC = c.cfg.KubeconfigYAML
	} else if strings.TrimSpace(c.cfg.KubeconfigPath) != "" {
		b, err := os.ReadFile(strings.TrimSpace(c.cfg.KubeconfigPath))
		if err != nil {
			return resolvedK8sEndpoint{}, fmt.Errorf("k8s: read kubeconfig: %w", err)
		}
		rawKC = b
	}
	if len(rawKC) > 0 {
		var kc kubeconfigFile
		if err := yaml.Unmarshal(rawKC, &kc); err != nil {
			return resolvedK8sEndpoint{}, fmt.Errorf("k8s: parse kubeconfig: %w", err)
		}
		ctxName := kc.CurrentContext
		var clusterName, userName string
		for _, ctxItem := range kc.Contexts {
			if ctxName == "" || ctxItem.Name == ctxName {
				clusterName = ctxItem.Context.Cluster
				userName = ctxItem.Context.User
				break
			}
		}
		for _, cl := range kc.Clusters {
			if clusterName == "" || cl.Name == clusterName {
				if serverURL == "" {
					serverURL = strings.TrimRight(strings.TrimSpace(cl.Cluster.Server), "/")
				}
				if cl.Cluster.CertificateAuthorityData != "" {
					if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cl.Cluster.CertificateAuthorityData)); err == nil {
						caPEM = decoded
					}
				} else if cl.Cluster.CertificateAuthority != "" {
					if pemBytes, err := os.ReadFile(strings.TrimSpace(cl.Cluster.CertificateAuthority)); err == nil {
						caPEM = pemBytes
					}
				}
				break
			}
		}
		for _, usr := range kc.Users {
			if userName == "" || usr.Name == userName {
				if strings.TrimSpace(usr.User.Token) != "" {
					bearerToken = strings.TrimSpace(usr.User.Token)
				} else if strings.TrimSpace(usr.User.TokenFile) != "" {
					if tokBytes, err := os.ReadFile(strings.TrimSpace(usr.User.TokenFile)); err == nil {
						bearerToken = strings.TrimSpace(string(tokBytes))
					}
				}
				break
			}
		}
	}

	// 2. Vault reference overrides inline kubeconfig token if configured.
	if strings.TrimSpace(c.cfg.TokenVaultRef) != "" {
		if c.cfg.Vault == nil {
			return resolvedK8sEndpoint{}, errors.New("k8s: vault is required when token_vault_ref is set")
		}
		tok, err := c.cfg.Vault.Get(strings.TrimSpace(c.cfg.TokenVaultRef))
		if err != nil {
			return resolvedK8sEndpoint{}, fmt.Errorf("k8s: resolve vault token %q: %w", c.cfg.TokenVaultRef, err)
		}
		bearerToken = strings.TrimSpace(tok)
	} else if bearerToken == "" && strings.TrimSpace(c.cfg.ServiceAccountTokenPath) != "" {
		tokBytes, err := os.ReadFile(strings.TrimSpace(c.cfg.ServiceAccountTokenPath))
		if err != nil {
			return resolvedK8sEndpoint{}, fmt.Errorf("k8s: read serviceaccount token: %w", err)
		}
		bearerToken = strings.TrimSpace(string(tokBytes))
	}

	if strings.TrimSpace(c.cfg.CACertPath) != "" {
		pemBytes, err := os.ReadFile(strings.TrimSpace(c.cfg.CACertPath))
		if err != nil {
			return resolvedK8sEndpoint{}, fmt.Errorf("k8s: read CA certificate: %w", err)
		}
		caPEM = pemBytes
	}

	if serverURL == "" {
		return resolvedK8sEndpoint{}, errors.New("k8s: API server URL is required")
	}
	if bearerToken == "" {
		return resolvedK8sEndpoint{}, errors.New("k8s: read-only bearer token is required (via Vault, ServiceAccount, or kubeconfig)")
	}

	client := c.cfg.HTTPClient
	if client == nil {
		if len(caPEM) > 0 {
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(caPEM)
			client = &http.Client{
				Timeout: 10 * time.Second,
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{
						MinVersion: tls.VersionTLS12,
						RootCAs:    pool,
					},
				},
			}
		} else {
			client = &http.Client{Timeout: 10 * time.Second}
		}
	}

	return resolvedK8sEndpoint{
		serverURL:   serverURL,
		bearerToken: bearerToken,
		client:      client,
	}, nil
}

func (c *Collector) doGetJSON(ctx context.Context, ep resolvedK8sEndpoint, path, acceptHeader string, dst any) error {
	fullURL := ep.serverURL + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+ep.bearerToken)
	if acceptHeader != "" {
		req.Header.Set("Accept", acceptHeader)
	} else {
		req.Header.Set("Accept", "application/json")
	}
	req.Header.Set("User-Agent", "kyuu-readonly-collector/0.3")

	resp, err := ep.client.Do(req)
	if err != nil {
		return fmt.Errorf("k8s: GET %s failed: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxK8sResponseBytes))
	if err != nil {
		return fmt.Errorf("k8s: read %s response: %w", path, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("k8s: GET %s returned status %d", path, resp.StatusCode)
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("k8s: decode %s json: %w", path, err)
	}
	return nil
}

// Kubernetes REST API wire structs (strictly read-only; Secret wire struct omits Data/StringData completely).

type k8sObjectMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	CreationTimestamp string            `json:"creationTimestamp"`
	Annotations       map[string]string `json:"annotations"`
	Labels            map[string]string `json:"labels"`
	OwnerReferences   []k8sOwner        `json:"ownerReferences"`
}

type k8sOwner struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

type k8sJobListWire struct {
	Items []struct {
		Metadata k8sObjectMeta `json:"metadata"`
	} `json:"items"`
}

type k8sCronJobListWire struct {
	Items []struct {
		Metadata k8sObjectMeta `json:"metadata"`
		Spec     struct {
			JobTemplate struct {
				Spec struct {
					Template struct {
						Spec k8sPodSpec `json:"spec"`
					} `json:"template"`
				} `json:"spec"`
			} `json:"jobTemplate"`
		} `json:"spec"`
	} `json:"items"`
}

// installer names what wrote an object and will write it again, and where its settings are.
func (m k8sObjectMeta) installer() (tool, source string) {
	if name := cmp.Or(m.Labels["helm.toolkit.fluxcd.io/name"], m.Labels["kustomize.toolkit.fluxcd.io/name"]); name != "" {
		return "Flux", name
	}
	if id := m.Annotations["argocd.argoproj.io/tracking-id"]; id != "" {
		app, _, _ := strings.Cut(id, ":")
		return "Argo CD", app
	}
	if app := m.Labels["argocd.argoproj.io/instance"]; app != "" {
		return "Argo CD", app
	}
	if release := m.Annotations["meta.helm.sh/release-name"]; release != "" {
		return "Helm", release
	}
	if name := m.Annotations["objectset.rio.cattle.io/owner-name"]; name != "" {
		if strings.HasSuffix(m.Annotations["objectset.rio.cattle.io/owner-gvk"], "Kind=Addon") {
			return "k3s", "/var/lib/rancher/k3s/server/manifests/" + name + ".yaml"
		}
		return "k3s", name
	}
	if len(m.OwnerReferences) > 0 {
		return m.OwnerReferences[0].Kind, m.OwnerReferences[0].Name
	}
	return "", ""
}

// ofCluster reports whether the cluster brings the object along: a cloud provider, or the program of k3s that installs
// charts.
func (m k8sObjectMeta) ofCluster() bool {
	return m.Labels["addonmanager.kubernetes.io/mode"] != "" || strings.HasSuffix(m.Annotations["objectset.rio.cattle.io/owner-gvk"], "Kind=HelmChart")
}

// workload returns what a person changes to change the pod: the Deployment behind its ReplicaSet, the CronJob behind
// its Job. cronJobs has the CronJob of a Job by "namespace/name".
func (m k8sObjectMeta) workload(cronJobs map[string]string) k8sOwner {
	if len(m.OwnerReferences) == 0 {
		return k8sOwner{}
	}
	owner := m.OwnerReferences[0]
	if name, found := strings.CutSuffix(owner.Name, "-"+m.Labels["pod-template-hash"]); found && owner.Kind == "ReplicaSet" {
		return k8sOwner{"Deployment", name}
	}
	if name := cronJobs[defaultNamespace(m.Namespace)+"/"+owner.Name]; name != "" && owner.Kind == "Job" {
		return k8sOwner{"CronJob", name}
	}
	return owner
}

// ownAccount returns the service account that a token belongs to, as "namespace/name", or nothing for other tokens.
func ownAccount(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Subject string `json:"sub"`
	}
	if err != nil || json.Unmarshal(body, &claims) != nil {
		return ""
	}
	return subject{Kind: "User", Name: claims.Subject}.account()
}

func (spec k8sPodSpec) account() string {
	return cmp.Or(strings.TrimSpace(spec.ServiceAccountName), strings.TrimSpace(spec.ServiceAccount), "default")
}

type k8sPodSecurityContext struct {
	RunAsNonRoot *bool  `json:"runAsNonRoot"`
	RunAsUser    *int64 `json:"runAsUser"`
}

type k8sContainerSecurityContext struct {
	Privileged               *bool  `json:"privileged"`
	RunAsNonRoot             *bool  `json:"runAsNonRoot"`
	RunAsUser                *int64 `json:"runAsUser"`
	AllowPrivilegeEscalation *bool  `json:"allowPrivilegeEscalation"`
	ReadOnlyRootFilesystem   *bool  `json:"readOnlyRootFilesystem"`
	Capabilities             *struct {
		Add  []string `json:"add"`
		Drop []string `json:"drop"`
	} `json:"capabilities"`
}

type k8sContainerSpec struct {
	Name            string                       `json:"name"`
	Image           string                       `json:"image"`
	SecurityContext *k8sContainerSecurityContext `json:"securityContext"`
	VolumeMounts    []struct {
		Name      string `json:"name"`
		MountPath string `json:"mountPath"`
		ReadOnly  bool   `json:"readOnly"`
	} `json:"volumeMounts"`
	Env []struct {
		Name      string `json:"name"`
		ValueFrom *struct {
			SecretKeyRef *struct {
				Name string `json:"name"`
				Key  string `json:"key"`
			} `json:"secretKeyRef"`
		} `json:"valueFrom"`
	} `json:"env"`
	EnvFrom []struct {
		SecretRef *struct {
			Name string `json:"name"`
		} `json:"secretRef"`
	} `json:"envFrom"`
}

type k8sPodSpec struct {
	ServiceAccountName string                 `json:"serviceAccountName"`
	ServiceAccount     string                 `json:"serviceAccount"`
	HostNetwork        bool                   `json:"hostNetwork"`
	HostPID            bool                   `json:"hostPID"`
	HostIPC            bool                   `json:"hostIPC"`
	SecurityContext    *k8sPodSecurityContext `json:"securityContext"`
	Containers         []k8sContainerSpec     `json:"containers"`
	InitContainers     []k8sContainerSpec     `json:"initContainers"`
	Volumes            []struct {
		Name     string `json:"name"`
		HostPath *struct {
			Path string `json:"path"`
		} `json:"hostPath"`
		Secret *struct {
			SecretName string `json:"secretName"`
		} `json:"secret"`
	} `json:"volumes"`
}

type k8sPodListWire struct {
	Items []struct {
		Metadata k8sObjectMeta `json:"metadata"`
		Spec     k8sPodSpec    `json:"spec"`
	} `json:"items"`
}

type k8sWorkloadListWire struct {
	Items []struct {
		Metadata k8sObjectMeta `json:"metadata"`
		Spec     struct {
			Replicas *int `json:"replicas"`
			Template struct {
				Spec k8sPodSpec `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	} `json:"items"`
}

type k8sServiceListWire struct {
	Items []struct {
		Metadata k8sObjectMeta `json:"metadata"`
		Spec     struct {
			Type        string   `json:"type"`
			ExternalIPs []string `json:"externalIPs"`
			Ports       []struct {
				Name     string `json:"name"`
				Protocol string `json:"protocol"`
				Port     int    `json:"port"`
				NodePort int    `json:"nodePort"`
			} `json:"ports"`
		} `json:"spec"`
		Status struct {
			LoadBalancer struct {
				Ingress []struct {
					IP       string `json:"ip"`
					Hostname string `json:"hostname"`
				} `json:"ingress"`
			} `json:"loadBalancer"`
		} `json:"status"`
	} `json:"items"`
}

type k8sIngressListWire struct {
	Items []struct {
		Metadata k8sObjectMeta `json:"metadata"`
		Spec     struct {
			IngressClassName string `json:"ingressClassName"`
			TLS              []struct {
				Hosts      []string `json:"hosts"`
				SecretName string   `json:"secretName"`
			} `json:"tls"`
			Rules []struct {
				Host string `json:"host"`
				HTTP *struct {
					Paths []struct {
						Path     string `json:"path"`
						PathType string `json:"pathType"`
						Backend  struct {
							Service *struct {
								Name string `json:"name"`
								Port struct {
									Number int    `json:"number"`
									Name   string `json:"name"`
								} `json:"port"`
							} `json:"service"`
						} `json:"backend"`
					} `json:"paths"`
				} `json:"http"`
			} `json:"rules"`
		} `json:"spec"`
	} `json:"items"`
}

type k8sClusterRoleListWire struct {
	Items []struct {
		Metadata k8sObjectMeta `json:"metadata"`
		Rules    []struct {
			APIGroups []string `json:"apiGroups"`
			Resources []string `json:"resources"`
			Verbs     []string `json:"verbs"`
		} `json:"rules"`
	} `json:"items"`
}

type k8sClusterRoleBindingListWire struct {
	Items []struct {
		Metadata k8sObjectMeta `json:"metadata"`
		RoleRef  struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"roleRef"`
		Subjects []struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"subjects"`
	} `json:"items"`
}

// k8sSecretListWire intentionally contains NO Data or StringData fields.
// Even if an API server returns full Secret objects instead of PartialObjectMetadataList,
// secret payload values are never decoded into Go strings or stored anywhere in memory.
type k8sSecretListWire struct {
	Items []struct {
		Metadata k8sObjectMeta `json:"metadata"`
		Type     string        `json:"type"`
	} `json:"items"`
}

type podSecurityExtraction struct {
	privilegedContainers []string
	rootContainers       []string
	hostPaths            []string
	sensitiveHostPaths   []string
	dangerousCaps        []string
	secretVolMounts      map[string][]string // secretName -> mountPaths
	secretEnvRefs        map[string]bool     // secretName -> true
}

func inspectPodSpec(spec k8sPodSpec) podSecurityExtraction {
	ext := podSecurityExtraction{
		secretVolMounts: make(map[string][]string),
		secretEnvRefs:   make(map[string]bool),
	}

	volSecretByName := make(map[string]string)
	for _, v := range spec.Volumes {
		if v.HostPath != nil && strings.TrimSpace(v.HostPath.Path) != "" {
			hp := filepath.ToSlash(strings.TrimSpace(v.HostPath.Path))
			ext.hostPaths = appendUnique(ext.hostPaths, hp)
			if IsSensitiveK8sHostPath(hp) {
				ext.sensitiveHostPaths = appendUnique(ext.sensitiveHostPaths, hp)
			}
		}
		if v.Secret != nil && strings.TrimSpace(v.Secret.SecretName) != "" {
			volSecretByName[v.Name] = strings.TrimSpace(v.Secret.SecretName)
		}
	}

	podNonRoot := spec.SecurityContext != nil && spec.SecurityContext.RunAsNonRoot != nil && *spec.SecurityContext.RunAsNonRoot
	var podUID *int64
	if spec.SecurityContext != nil && spec.SecurityContext.RunAsUser != nil {
		podUID = spec.SecurityContext.RunAsUser
	}

	allContainers := append([]k8sContainerSpec{}, spec.InitContainers...)
	allContainers = append(allContainers, spec.Containers...)

	for _, ctr := range allContainers {
		cName := strings.TrimSpace(ctr.Name)
		if cName == "" {
			cName = "container"
		}
		sc := ctr.SecurityContext
		if sc != nil && sc.Privileged != nil && *sc.Privileged {
			ext.privilegedContainers = appendUnique(ext.privilegedContainers, cName)
		}

		// Determine root execution: container overrides pod securityContext.
		runsAsRoot := true
		switch {
		case sc != nil && sc.RunAsUser != nil:
			runsAsRoot = (*sc.RunAsUser == 0)
		case sc != nil && sc.RunAsNonRoot != nil && *sc.RunAsNonRoot:
			runsAsRoot = false
		case podUID != nil:
			runsAsRoot = (*podUID == 0)
		case podNonRoot:
			runsAsRoot = false
		}
		if runsAsRoot {
			ext.rootContainers = appendUnique(ext.rootContainers, cName)
		}

		if sc != nil && sc.Capabilities != nil {
			for _, capAdd := range sc.Capabilities.Add {
				norm := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(capAdd)), "CAP_")
				if IsDangerousCapability(norm) {
					ext.dangerousCaps = appendUnique(ext.dangerousCaps, norm)
				}
			}
		}

		for _, vm := range ctr.VolumeMounts {
			if secName, ok := volSecretByName[vm.Name]; ok {
				ext.secretVolMounts[secName] = appendUnique(ext.secretVolMounts[secName], vm.MountPath)
			}
		}
		for _, envItem := range ctr.Env {
			if envItem.ValueFrom != nil && envItem.ValueFrom.SecretKeyRef != nil {
				if sn := strings.TrimSpace(envItem.ValueFrom.SecretKeyRef.Name); sn != "" {
					ext.secretEnvRefs[sn] = true
				}
			}
		}
		for _, ef := range ctr.EnvFrom {
			if ef.SecretRef != nil {
				if sn := strings.TrimSpace(ef.SecretRef.Name); sn != "" {
					ext.secretEnvRefs[sn] = true
				}
			}
		}
	}

	return ext
}

// Collect queries Pods, Workloads, Services, Ingresses, ClusterRoleBindings, and Secret metadata.
func (c *Collector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	ep, err := c.resolveEndpoint()
	if err != nil {
		return nil, err
	}

	clusterID := strings.TrimSpace(c.cfg.ClusterID)
	if clusterID == "" {
		clusterID = "k3s-default"
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "k8s:" + clusterID
	}
	now := c.cfg.Now().UTC()

	var facts []core.Fact
	mountedBySecret := make(map[string][]string) // "ns/secretName" -> pod names
	envBySecret := make(map[string][]string)     // "ns/secretName" -> pod names

	var version struct {
		GitVersion string `json:"gitVersion"`
	}
	_ = c.doGetJSON(ctx, ep, "/version", "", &version) // only names the system that a fix was tried on
	add := func(kind, key string, data map[string]any) {
		data["cluster"], data["cluster_version"] = clusterID, version.GitVersion
		facts = append(facts, core.NewFact(c.ID(), targetID, kind, clusterID+":"+key, data))
	}

	cronJobs := map[string]string{} // "ns/job" -> the CronJob that started it
	var jobList k8sJobListWire
	if err := c.doGetJSON(ctx, ep, "/apis/batch/v1/jobs", "", &jobList); err == nil {
		for _, job := range jobList.Items {
			if owner := job.Metadata.workload(nil); owner.Kind == "CronJob" {
				cronJobs[defaultNamespace(job.Metadata.Namespace)+"/"+job.Metadata.Name] = owner.Name
			}
		}
	}

	// 1. Pods
	var podList k8sPodListWire
	if err := c.doGetJSON(ctx, ep, "/api/v1/pods", "", &podList); err != nil {
		return nil, err
	}
	for _, p := range podList.Items {
		ns := defaultNamespace(p.Metadata.Namespace)
		name := strings.TrimSpace(p.Metadata.Name)
		if name == "" {
			continue
		}
		owner := p.Metadata.workload(cronJobs)

		ext := inspectPodSpec(p.Spec)
		for secName := range ext.secretVolMounts {
			k := ns + "/" + secName
			mountedBySecret[k] = appendUnique(mountedBySecret[k], name)
		}
		for secName := range ext.secretEnvRefs {
			k := ns + "/" + secName
			envBySecret[k] = appendUnique(envBySecret[k], name)
		}

		var containerNames []string
		for _, ctr := range p.Spec.Containers {
			containerNames = append(containerNames, ctr.Name)
		}

		add(FactKindK8sPod, ns+"/"+name, map[string]any{
			"namespace":             ns,
			"name":                  name,
			"workload_kind":         owner.Kind,
			"workload_name":         owner.Name,
			"service_account":       p.Spec.account(),
			"is_system_namespace":   IsSystemNamespace(ns),
			"host_network":          p.Spec.HostNetwork,
			"host_pid":              p.Spec.HostPID,
			"host_ipc":              p.Spec.HostIPC,
			"containers":            containerNames,
			"privileged_containers": ext.privilegedContainers,
			"root_containers":       ext.rootContainers,
			"host_paths":            ext.hostPaths,
			"sensitive_host_paths":  ext.sensitiveHostPaths,
			"dangerous_caps":        ext.dangerousCaps,
		})
	}

	// 2. Workloads (Deployments, DaemonSets, StatefulSets, CronJobs)
	addWorkload := func(kind string, m k8sObjectMeta, replicas *int, spec k8sPodSpec) {
		ns, name := defaultNamespace(m.Namespace), strings.TrimSpace(m.Name)
		if name == "" {
			return
		}
		count := 1
		if replicas != nil {
			count = *replicas
		}
		ext := inspectPodSpec(spec)
		tool, source := m.installer()
		add(FactKindK8sWorkload, ns+"/"+kind+"/"+name, map[string]any{
			"namespace":             ns,
			"kind":                  kind,
			"name":                  name,
			"replicas":              count,
			"service_account":       spec.account(),
			"installed_by":          tool,
			"installed_from":        source,
			"is_system_namespace":   IsSystemNamespace(ns),
			"host_network":          spec.HostNetwork,
			"host_pid":              spec.HostPID,
			"host_ipc":              spec.HostIPC,
			"privileged_containers": ext.privilegedContainers,
			"root_containers":       ext.rootContainers,
			"host_paths":            ext.hostPaths,
			"sensitive_host_paths":  ext.sensitiveHostPaths,
			"dangerous_caps":        ext.dangerousCaps,
		})
	}
	workloadEndpoints := []struct {
		kind string
		path string
	}{
		{kind: "Deployment", path: "/apis/apps/v1/deployments"},
		{kind: "DaemonSet", path: "/apis/apps/v1/daemonsets"},
		{kind: "StatefulSet", path: "/apis/apps/v1/statefulsets"},
	}
	for _, we := range workloadEndpoints {
		var wlList k8sWorkloadListWire
		if err := c.doGetJSON(ctx, ep, we.path, "", &wlList); err != nil {
			continue
		}
		for _, wl := range wlList.Items {
			addWorkload(we.kind, wl.Metadata, wl.Spec.Replicas, wl.Spec.Template.Spec)
		}
	}
	var cronList k8sCronJobListWire
	if err := c.doGetJSON(ctx, ep, "/apis/batch/v1/cronjobs", "", &cronList); err == nil {
		for _, cj := range cronList.Items {
			addWorkload("CronJob", cj.Metadata, nil, cj.Spec.JobTemplate.Spec.Template.Spec)
		}
	}

	// 3. Services (NodePort / LoadBalancer / externalIPs)
	var svcList k8sServiceListWire
	if err := c.doGetJSON(ctx, ep, "/api/v1/services", "", &svcList); err == nil {
		for _, svc := range svcList.Items {
			ns := defaultNamespace(svc.Metadata.Namespace)
			name := strings.TrimSpace(svc.Metadata.Name)
			if name == "" {
				continue
			}
			svcType := strings.TrimSpace(svc.Spec.Type)
			if svcType == "" {
				svcType = "ClusterIP"
			}
			var lbIngress []string
			for _, ing := range svc.Status.LoadBalancer.Ingress {
				if strings.TrimSpace(ing.IP) != "" {
					lbIngress = appendUnique(lbIngress, strings.TrimSpace(ing.IP))
				}
				if strings.TrimSpace(ing.Hostname) != "" {
					lbIngress = appendUnique(lbIngress, strings.TrimSpace(ing.Hostname))
				}
			}
			var ports []int
			var nodePorts []int
			for _, sp := range svc.Spec.Ports {
				if sp.Port > 0 {
					ports = append(ports, sp.Port)
				}
				if sp.NodePort > 0 {
					nodePorts = append(nodePorts, sp.NodePort)
				}
			}
			sort.Ints(ports)
			sort.Ints(nodePorts)

			tunnelIsolated := isServiceTunnelOrInternalIsolated(svc.Metadata.Annotations, svc.Metadata.Labels)

			add(FactKindK8sService, ns+"/"+name, map[string]any{
				"namespace":           ns,
				"name":                name,
				"service_type":        svcType,
				"ports":               ports,
				"node_ports":          nodePorts,
				"external_ips":        svc.Spec.ExternalIPs,
				"load_balancer_addrs": lbIngress,
				"tunnel_isolated":     tunnelIsolated,
				"is_system_namespace": IsSystemNamespace(ns),
			})
		}
	}

	// 4. Ingresses (including static auth & rate-limit annotation extraction for ZT-05)
	var ingList k8sIngressListWire
	if err := c.doGetJSON(ctx, ep, "/apis/networking.k8s.io/v1/ingresses", "", &ingList); err == nil {
		for _, ing := range ingList.Items {
			ns := defaultNamespace(ing.Metadata.Namespace)
			name := strings.TrimSpace(ing.Metadata.Name)
			if name == "" {
				continue
			}
			ingClass := strings.TrimSpace(ing.Spec.IngressClassName)
			if ingClass == "" && ing.Metadata.Annotations != nil {
				ingClass = strings.TrimSpace(ing.Metadata.Annotations["kubernetes.io/ingress.class"])
			}
			authConfigured, authMech := detectIngressAuthAnnotations(ing.Metadata.Annotations)
			rateLimitConfigured := detectIngressRateLimitAnnotations(ing.Metadata.Annotations)
			tunnelIsolated := strings.EqualFold(ingClass, "tailscale") ||
				strings.EqualFold(ingClass, "cloudflare-tunnel") ||
				isServiceTunnelOrInternalIsolated(ing.Metadata.Annotations, ing.Metadata.Labels)

			for rIdx, rule := range ing.Spec.Rules {
				host := strings.TrimSpace(rule.Host)
				if rule.HTTP == nil {
					continue
				}
				for pIdx, pathItem := range rule.HTTP.Paths {
					p := strings.TrimSpace(pathItem.Path)
					if p == "" {
						p = "/"
					}
					svcName := ""
					svcPort := 0
					if pathItem.Backend.Service != nil {
						svcName = pathItem.Backend.Service.Name
						svcPort = pathItem.Backend.Service.Port.Number
					}
					add(FactKindK8sIngress, fmt.Sprintf("%s/%s:%d:%d", ns, name, rIdx, pIdx), map[string]any{
						"namespace":             ns,
						"name":                  name,
						"ingress_class":         ingClass,
						"host":                  host,
						"path":                  p,
						"backend_service":       svcName,
						"backend_port":          svcPort,
						"tls_enabled":           len(ing.Spec.TLS) > 0,
						"auth_configured":       authConfigured,
						"auth_mechanism":        authMech,
						"rate_limit_configured": rateLimitConfigured,
						"tunnel_isolated":       tunnelIsolated,
						"is_system_namespace":   IsSystemNamespace(ns),
					})
				}
			}
		}
	}

	// 5. ClusterRoles & ClusterRoleBindings
	fullRoles := map[string]bool{"cluster-admin": true}
	var crList k8sClusterRoleListWire
	if err := c.doGetJSON(ctx, ep, "/apis/rbac.authorization.k8s.io/v1/clusterroles", "", &crList); err == nil {
		for _, cr := range crList.Items {
			for _, rule := range cr.Rules {
				// Whoever can write secrets of every namespace gets the token of any account that way.
				if containsStr(rule.Verbs, "*") && (containsStr(rule.APIGroups, "*") || containsStr(rule.APIGroups, "")) &&
					(containsStr(rule.Resources, "*") || containsStr(rule.Resources, "secrets")) {
					fullRoles[cr.Metadata.Name] = true
				}
			}
		}
	}

	own := ownAccount(ep.bearerToken)
	var crbList k8sClusterRoleBindingListWire
	if err := c.doGetJSON(ctx, ep, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "", &crbList); err == nil {
		for _, crb := range crbList.Items {
			name := strings.TrimSpace(crb.Metadata.Name)
			if name == "" {
				continue
			}
			roleName := strings.TrimSpace(crb.RoleRef.Name)
			subjects := make([]string, 0, len(crb.Subjects))
			for _, s := range crb.Subjects {
				subjects = append(subjects, subject{s.Kind, s.Namespace, s.Name}.String())
			}
			tool, source := crb.Metadata.installer()
			add(FactKindK8sClusterRoleBinding, name, map[string]any{
				"name":                     name,
				"role_kind":                crb.RoleRef.Kind,
				"role_name":                roleName,
				"is_cluster_admin":         roleName == "cluster-admin",
				"has_wildcard_permissions": fullRoles[roleName],
				"subjects":                 subjects,
				"installed_by":             tool,
				"installed_from":           source,
				"of_cluster":               crb.Metadata.ofCluster(),
				"collector_account":        own,
			})
		}
	}

	// 6. Secret Metadata ONLY (PartialObjectMetadataList header + zero Data/StringData fields in wire struct)
	var secList k8sSecretListWire
	metaOnlyAccept := "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io, application/json"
	if err := c.doGetJSON(ctx, ep, "/api/v1/secrets", metaOnlyAccept, &secList); err == nil {
		for _, sec := range secList.Items {
			ns := defaultNamespace(sec.Metadata.Namespace)
			name := strings.TrimSpace(sec.Metadata.Name)
			if name == "" {
				continue
			}
			secType := strings.TrimSpace(sec.Type)
			if secType == "" {
				secType = "Opaque"
			}
			ageDays := computeK8sAgeDays(sec.Metadata.CreationTimestamp, now)
			lookupKey := ns + "/" + name
			volPods := mountedBySecret[lookupKey]
			envPods := envBySecret[lookupKey]

			add(FactKindK8sSecretMeta, ns+"/"+name, map[string]any{
				"namespace":           ns,
				"secret_name":         name,
				"secret_type":         secType,
				"created_at":          strings.TrimSpace(sec.Metadata.CreationTimestamp),
				"secret_age_days":     ageDays,
				"mount_count":         len(volPods) + len(envPods),
				"mounted_by_pods":     volPods,
				"env_used_by_pods":    envPods,
				"is_system_namespace": IsSystemNamespace(ns),
			})
		}
	}

	return facts, nil
}

// IsSystemNamespace reports whether ns is a built-in Kubernetes or K3s control-plane namespace.
func IsSystemNamespace(ns string) bool {
	switch strings.ToLower(strings.TrimSpace(ns)) {
	case "kube-system", "kube-public", "kube-node-lease":
		return true
	default:
		return false
	}
}

// IsSensitiveK8sHostPath reports whether a pod hostPath volume exposes critical host or K3s state.
func IsSensitiveK8sHostPath(p string) bool {
	clean := filepath.ToSlash(strings.TrimSpace(p))
	if clean == "" {
		return false
	}
	if clean == "/" {
		return true
	}
	if strings.Contains(clean, "docker.sock") || strings.Contains(clean, "containerd.sock") {
		return true
	}
	sensitivePrefixes := []string{
		"/etc",
		"/root",
		"/proc",
		"/sys",
		"/boot",
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/var/lib/rancher/k3s",
		"/etc/rancher/k3s",
		"/var/lib/kubelet",
		"/etc/kubernetes",
	}
	for _, pref := range sensitivePrefixes {
		if clean == pref || strings.HasPrefix(clean, pref+"/") {
			return true
		}
	}
	return false
}

// IsDangerousCapability reports whether a Linux capability name (without CAP_ prefix) enables container escape or host tampering.
func IsDangerousCapability(norm string) bool {
	switch strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(norm)), "CAP_") {
	case "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "DAC_OVERRIDE", "SYS_RAWIO", "BPF", "ALL":
		return true
	default:
		return false
	}
}

func isServiceTunnelOrInternalIsolated(annotations, labels map[string]string) bool {
	for k, v := range annotations {
		lk := strings.ToLower(strings.TrimSpace(k))
		lv := strings.ToLower(strings.TrimSpace(v))
		switch {
		case strings.Contains(lk, "tailscale.com/") && lv != "false":
			return true
		case strings.Contains(lk, "cloudflare") && strings.Contains(lk, "tunnel"):
			return true
		case strings.Contains(lk, "load-balancer-internal") && (lv == "true" || lv == "0.0.0.0/0"):
			return true
		case lk == "networking.gke.io/load-balancer-type" && lv == "internal":
			return true
		case lk == "service.beta.kubernetes.io/azure-load-balancer-internal" && lv == "true":
			return true
		case lk == "load-balancer.hetzner.cloud/disable-public-network" && lv == "true":
			return true
		}
	}
	for k, v := range labels {
		lk := strings.ToLower(strings.TrimSpace(k))
		lv := strings.ToLower(strings.TrimSpace(v))
		if strings.Contains(lk, "tailscale") || lv == "tailscale" || lv == "wireguard" || lv == "cloudflare-tunnel" {
			return true
		}
	}
	return false
}

func detectIngressAuthAnnotations(annotations map[string]string) (bool, string) {
	for k, v := range annotations {
		lk := strings.ToLower(strings.TrimSpace(k))
		lv := strings.ToLower(strings.TrimSpace(v))
		if lv == "" || lv == "false" || lv == "none" {
			continue
		}
		switch {
		case lk == "nginx.ingress.kubernetes.io/auth-url":
			return true, "nginx_external_auth"
		case lk == "nginx.ingress.kubernetes.io/auth-type":
			return true, "nginx_" + lv
		case lk == "traefik.ingress.kubernetes.io/router.middlewares":
			if strings.Contains(lv, "auth") || strings.Contains(lv, "oauth") || strings.Contains(lv, "jwt") || strings.Contains(lv, "sso") {
				return true, "traefik_middleware"
			}
		case strings.Contains(lk, "cloudflare-access") || strings.Contains(lk, "oauth2-proxy") || strings.Contains(lk, "authelia"):
			return true, lk
		case lk == "haproxy.org/auth-type":
			return true, "haproxy_" + lv
		}
	}
	return false, ""
}

func detectIngressRateLimitAnnotations(annotations map[string]string) bool {
	for k, v := range annotations {
		lk := strings.ToLower(strings.TrimSpace(k))
		lv := strings.ToLower(strings.TrimSpace(v))
		if lv == "" || lv == "0" || lv == "false" {
			continue
		}
		if strings.HasPrefix(lk, "nginx.ingress.kubernetes.io/limit-") {
			return true
		}
		if lk == "traefik.ingress.kubernetes.io/router.middlewares" &&
			(strings.Contains(lv, "ratelimit") || strings.Contains(lv, "rate-limit") || strings.Contains(lv, "inflight")) {
			return true
		}
		if strings.Contains(lk, "rate-limit") || strings.Contains(lk, "ratelimit") {
			return true
		}
	}
	return false
}

func defaultNamespace(ns string) string {
	trimmed := strings.TrimSpace(ns)
	if trimmed == "" {
		return "default"
	}
	return trimmed
}

func computeK8sAgeDays(ts string, now time.Time) int {
	trimmed := strings.TrimSpace(ts)
	if trimmed == "" {
		return 0
	}
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano} {
		if parsed, err := time.Parse(layout, trimmed); err == nil {
			if now.Before(parsed) {
				return 0
			}
			return int(now.Sub(parsed).Hours() / 24)
		}
	}
	return 0
}

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func anyInt(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n, true
		}
	}
	return 0, false
}
