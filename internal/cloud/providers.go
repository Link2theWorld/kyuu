package cloud

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func doBearerJSONGet(ctx context.Context, client *http.Client, token, endpoint string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kyuu-readonly-collector/0.3")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("cloud: GET %s failed: %w", endpoint, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCloudResponseBytes))
	if err != nil {
		return fmt.Errorf("cloud: read %s response: %w", endpoint, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("cloud: GET %s returned status %d", endpoint, resp.StatusCode)
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("cloud: decode %s json: %w", endpoint, err)
	}
	return nil
}

// ============================================================================
// 1. Hetzner Cloud Read-Only Collector
// ============================================================================

// HetznerCollectorConfig configures the read-only Hetzner Cloud API collector.
type HetznerCollectorConfig struct {
	ProjectID     string
	BaseURL       string
	Vault         *security.Vault
	TokenVaultRef string
	HTTPClient    *http.Client
}

// HetznerCollector collects Hetzner Cloud firewalls (inbound/outbound) and public server/primary IPs.
type HetznerCollector struct {
	cfg HetznerCollectorConfig
}

// NewHetznerCollector constructs a read-only HetznerCollector.
func NewHetznerCollector(cfg HetznerCollectorConfig) *HetznerCollector {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://api.hetzner.cloud/v1"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &HetznerCollector{cfg: cfg}
}

func (c *HetznerCollector) ID() string { return CollectorIDHetzner }

type hetznerFirewallsResponse struct {
	Firewalls []struct {
		ID    int64  `json:"id"`
		Name  string `json:"name"`
		Rules []struct {
			Direction      string   `json:"direction"`
			Description    string   `json:"description"`
			Protocol       string   `json:"protocol"`
			Port           string   `json:"port"`
			SourceIPs      []string `json:"source_ips"`
			DestinationIPs []string `json:"destination_ips"`
		} `json:"rules"`
		AppliedTo []struct {
			Type   string `json:"type"`
			Server *struct {
				ID int64 `json:"id"`
			} `json:"server,omitempty"`
			// Matching holds the servers that a label selector picks. It is empty when no server has the label.
			Matching *[]struct {
				Server *struct {
					ID int64 `json:"id"`
				} `json:"server,omitempty"`
			} `json:"applied_to_resources"`
		} `json:"applied_to"`
	} `json:"firewalls"`
}

type hetznerServersResponse struct {
	Servers []struct {
		ID        int64  `json:"id"`
		Name      string `json:"name"`
		PublicNet struct {
			IPv4 struct {
				IP      string `json:"ip"`
				Blocked bool   `json:"blocked"`
			} `json:"ipv4"`
			IPv6 struct {
				IP      string `json:"ip"`
				Blocked bool   `json:"blocked"`
			} `json:"ipv6"`
		} `json:"public_net"`
		Datacenter struct {
			Name string `json:"name"`
		} `json:"datacenter"`
	} `json:"servers"`
}

type hetznerPrimaryIPsResponse struct {
	PrimaryIPs []struct {
		ID         int64  `json:"id"`
		Name       string `json:"name"`
		IP         string `json:"ip"`
		Type       string `json:"type"`
		AssigneeID *int64 `json:"assignee_id"`
		Datacenter struct {
			Name string `json:"name"`
		} `json:"datacenter"`
	} `json:"primary_ips"`
}

// Collect reads firewalls, servers, and primary IPs from Hetzner Cloud using a read-only API token.
func (c *HetznerCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	token, err := resolveVaultCredential(c.cfg.Vault, c.cfg.TokenVaultRef)
	if err != nil {
		return nil, err
	}

	projectID := strings.TrimSpace(c.cfg.ProjectID)
	if projectID == "" {
		projectID = "hetzner-default"
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "hetzner:" + projectID
	}
	base := strings.TrimRight(strings.TrimSpace(c.cfg.BaseURL), "/")

	var facts []core.Fact

	var fwResp hetznerFirewallsResponse
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, base+"/firewalls", &fwResp); err != nil {
		return nil, err
	}
	for _, fw := range fwResp.Firewalls {
		fwID := strconv.FormatInt(fw.ID, 10)
		var attached []string
		guards := false
		for _, ap := range fw.AppliedTo {
			if ap.Server != nil && ap.Server.ID > 0 {
				attached = append(attached, strconv.FormatInt(ap.Server.ID, 10))
			}
			if ap.Server != nil || ap.Matching == nil {
				guards = true
				continue
			}
			for _, m := range *ap.Matching {
				guards = true
				if m.Server != nil {
					attached = mergeUniqueStrings(attached, []string{strconv.FormatInt(m.Server.ID, 10)})
				}
			}
		}
		for rIdx, r := range fw.Rules {
			dir := "inbound"
			cidrs := r.SourceIPs
			if strings.EqualFold(r.Direction, "out") || strings.EqualFold(r.Direction, "outbound") {
				dir = "outbound"
				cidrs = r.DestinationIPs
			}
			proto := strings.ToLower(strings.TrimSpace(r.Protocol))
			if proto == "" || proto == "any" {
				proto = "all"
			}
			fromPort, toPort := parsePortRangeString(r.Port)
			for cIdx, cidr := range cidrs {
				cidr = strings.TrimSpace(cidr)
				if cidr == "" {
					continue
				}
				key := fmt.Sprintf("hetzner:%s:%s:%d:%d:%s", fwID, dir, rIdx, cIdx, cidr)
				facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudFirewallRule, key, map[string]any{
					"provider":         "hetzner",
					"account_id":       projectID,
					"firewall_id":      fwID,
					"firewall_name":    fw.Name,
					"direction":        dir,
					"protocol":         proto,
					"from_port":        fromPort,
					"to_port":          toPort,
					"cidr":             cidr,
					"open_to_world":    IsWorldOpenCIDR(cidr),
					"rule_sources":     cidrs,
					"rule_ports":       r.Port,
					"rule_description": r.Description,
					"action":           "allow",
					"attached_targets": attached,
					"unattached":       !guards,
				}))
			}
		}
	}

	seenIPs := make(map[string]bool)
	addIP := func(resID, resName, ip, ver, region, attached string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seenIPs[ip] {
			return
		}
		seenIPs[ip] = true
		facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudPublicIP, "hetzner:"+ip, map[string]any{
			"provider":      "hetzner",
			"account_id":    projectID,
			"region":        region,
			"resource_id":   resID,
			"resource_name": resName,
			"public_ip":     ip,
			"ip_version":    ver,
			"attached_to":   attached,
		}))
	}

	var srvResp hetznerServersResponse
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, base+"/servers", &srvResp); err != nil {
		return nil, err
	}
	for _, s := range srvResp.Servers {
		sid := strconv.FormatInt(s.ID, 10)
		if !s.PublicNet.IPv4.Blocked {
			addIP(sid, s.Name, s.PublicNet.IPv4.IP, "ipv4", s.Datacenter.Name, s.Name)
		}
		if !s.PublicNet.IPv6.Blocked {
			addIP(sid, s.Name, s.PublicNet.IPv6.IP, "ipv6", s.Datacenter.Name, s.Name)
		}
	}

	var pipResp hetznerPrimaryIPsResponse
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, base+"/primary_ips", &pipResp); err == nil {
		for _, p := range pipResp.PrimaryIPs {
			pid := strconv.FormatInt(p.ID, 10)
			attached := ""
			if p.AssigneeID != nil && *p.AssigneeID > 0 {
				attached = strconv.FormatInt(*p.AssigneeID, 10)
			}
			ver := strings.ToLower(strings.TrimSpace(p.Type))
			if ver == "" {
				ver = "ipv4"
			}
			addIP(pid, p.Name, p.IP, ver, p.Datacenter.Name, attached)
		}
	}

	return facts, nil
}

// ============================================================================
// 2. DigitalOcean Read-Only Collector
// ============================================================================

// DigitalOceanCollectorConfig configures the read-only DigitalOcean v2 API collector.
type DigitalOceanCollectorConfig struct {
	AccountID     string
	BaseURL       string
	Vault         *security.Vault
	TokenVaultRef string
	HTTPClient    *http.Client
}

// DigitalOceanCollector collects DigitalOcean Cloud Firewalls and public Droplet / Reserved IPs.
type DigitalOceanCollector struct {
	cfg DigitalOceanCollectorConfig
}

// NewDigitalOceanCollector constructs a read-only DigitalOceanCollector.
func NewDigitalOceanCollector(cfg DigitalOceanCollectorConfig) *DigitalOceanCollector {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://api.digitalocean.com/v2"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &DigitalOceanCollector{cfg: cfg}
}

func (c *DigitalOceanCollector) ID() string { return CollectorIDDigitalOcean }

type doFirewallsResponse struct {
	Firewalls []struct {
		ID           string   `json:"id"`
		Name         string   `json:"name"`
		DropletIDs   []int64  `json:"droplet_ids"`
		Tags         []string `json:"tags"`
		InboundRules []struct {
			Action   string `json:"action"`
			Protocol string `json:"protocol"`
			Ports    string `json:"ports"`
			Sources  struct {
				Addresses     []string `json:"addresses"`
				Tags          []string `json:"tags"`
				Droplets      []int64  `json:"droplet_ids"`
				LoadBalancers []string `json:"load_balancer_uids"`
				Clusters      []string `json:"kubernetes_ids"`
			} `json:"sources"`
		} `json:"inbound_rules"`
		OutboundRules []struct {
			Protocol     string `json:"protocol"`
			Ports        string `json:"ports"`
			Destinations struct {
				Addresses []string `json:"addresses"`
			} `json:"destinations"`
		} `json:"outbound_rules"`
	} `json:"firewalls"`
}

type doDropletsResponse struct {
	Droplets []struct {
		ID     int64    `json:"id"`
		Name   string   `json:"name"`
		Tags   []string `json:"tags"`
		Region struct {
			Slug string `json:"slug"`
		} `json:"region"`
		Networks struct {
			V4 []struct {
				IPAddress string `json:"ip_address"`
				Type      string `json:"type"`
			} `json:"v4"`
			V6 []struct {
				IPAddress string `json:"ip_address"`
				Type      string `json:"type"`
			} `json:"v6"`
		} `json:"networks"`
	} `json:"droplets"`
}

type doReservedIPsResponse struct {
	ReservedIPs []struct {
		IP     string `json:"ip"`
		Region struct {
			Slug string `json:"slug"`
		} `json:"region"`
		Droplet *struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"droplet"`
	} `json:"reserved_ips"`
}

// Collect reads DigitalOcean cloud firewalls, droplets, and reserved IPs using a read-only token.
func (c *DigitalOceanCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	token, err := resolveVaultCredential(c.cfg.Vault, c.cfg.TokenVaultRef)
	if err != nil {
		return nil, err
	}

	accountID := strings.TrimSpace(c.cfg.AccountID)
	if accountID == "" {
		accountID = "do-default"
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "digitalocean:" + accountID
	}
	base := strings.TrimRight(strings.TrimSpace(c.cfg.BaseURL), "/")

	var facts []core.Fact

	var fwResp doFirewallsResponse
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, base+"/firewalls", &fwResp); err != nil {
		return nil, err
	}
	var dropResp doDropletsResponse
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, base+"/droplets", &dropResp); err != nil {
		return nil, err
	}
	for _, fw := range fwResp.Firewalls {
		attached := make([]string, 0, len(fw.DropletIDs))
		for _, did := range fw.DropletIDs {
			attached = append(attached, strconv.FormatInt(did, 10))
		}
		for _, d := range dropResp.Droplets {
			if slices.ContainsFunc(d.Tags, func(tag string) bool { return slices.Contains(fw.Tags, tag) }) {
				attached = mergeUniqueStrings(attached, []string{strconv.FormatInt(d.ID, 10)})
			}
		}
		for rIdx, inRule := range fw.InboundRules {
			proto := normalizeSimpleProto(inRule.Protocol)
			fromPort, toPort := parsePortRangeString(inRule.Ports)
			// As doctl names them.
			var sources []string
			for key, values := range map[string][]string{
				"tag": inRule.Sources.Tags, "load_balancer_uid": inRule.Sources.LoadBalancers, "kubernetes_id": inRule.Sources.Clusters,
			} {
				for _, v := range values {
					sources = append(sources, key+":"+v)
				}
			}
			for _, id := range inRule.Sources.Droplets {
				sources = append(sources, "droplet_id:"+strconv.FormatInt(id, 10))
			}
			slices.Sort(sources)
			for i, a := range inRule.Sources.Addresses {
				sources = slices.Insert(sources, i, "address:"+strings.TrimSpace(a))
			}
			for cIdx, cidr := range inRule.Sources.Addresses {
				cidr = strings.TrimSpace(cidr)
				if cidr == "" {
					continue
				}
				key := fmt.Sprintf("do:%s:inbound:%d:%d:%s", fw.ID, rIdx, cIdx, cidr)
				facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudFirewallRule, key, map[string]any{
					"provider":         "digitalocean",
					"account_id":       accountID,
					"firewall_id":      fw.ID,
					"firewall_name":    fw.Name,
					"direction":        "inbound",
					"protocol":         proto,
					"from_port":        fromPort,
					"to_port":          toPort,
					"cidr":             cidr,
					"open_to_world":    IsWorldOpenCIDR(cidr),
					"rule_sources":     sources,
					"rule_ports":       inRule.Ports,
					"action":           cmp.Or(strings.ToLower(inRule.Action), "allow"),
					"attached_targets": attached,
					"unattached":       len(attached) == 0 && len(fw.Tags) == 0,
				}))
			}
		}
		for rIdx, outRule := range fw.OutboundRules {
			proto := normalizeSimpleProto(outRule.Protocol)
			fromPort, toPort := parsePortRangeString(outRule.Ports)
			for cIdx, cidr := range outRule.Destinations.Addresses {
				cidr = strings.TrimSpace(cidr)
				if cidr == "" {
					continue
				}
				key := fmt.Sprintf("do:%s:outbound:%d:%d:%s", fw.ID, rIdx, cIdx, cidr)
				facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudFirewallRule, key, map[string]any{
					"provider":         "digitalocean",
					"account_id":       accountID,
					"firewall_id":      fw.ID,
					"firewall_name":    fw.Name,
					"direction":        "outbound",
					"protocol":         proto,
					"from_port":        fromPort,
					"to_port":          toPort,
					"cidr":             cidr,
					"open_to_world":    IsWorldOpenCIDR(cidr),
					"action":           "allow",
					"attached_targets": attached,
				}))
			}
		}
	}

	seenIPs := make(map[string]bool)
	addIP := func(resID, resName, ip, ver, region, attached string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seenIPs[ip] {
			return
		}
		seenIPs[ip] = true
		facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudPublicIP, "do:"+ip, map[string]any{
			"provider":      "digitalocean",
			"account_id":    accountID,
			"region":        region,
			"resource_id":   resID,
			"resource_name": resName,
			"public_ip":     ip,
			"ip_version":    ver,
			"attached_to":   attached,
		}))
	}

	for _, d := range dropResp.Droplets {
		did := strconv.FormatInt(d.ID, 10)
		for _, n4 := range d.Networks.V4 {
			if strings.EqualFold(n4.Type, "public") {
				addIP(did, d.Name, n4.IPAddress, "ipv4", d.Region.Slug, d.Name)
			}
		}
		for _, n6 := range d.Networks.V6 {
			if strings.EqualFold(n6.Type, "public") {
				addIP(did, d.Name, n6.IPAddress, "ipv6", d.Region.Slug, d.Name)
			}
		}
	}

	var rsvResp doReservedIPsResponse
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, base+"/reserved_ips", &rsvResp); err == nil {
		for _, r := range rsvResp.ReservedIPs {
			attached := ""
			if r.Droplet != nil {
				attached = r.Droplet.Name
			}
			addIP(r.IP, r.IP, r.IP, "ipv4", r.Region.Slug, attached)
		}
	}

	return facts, nil
}

// ============================================================================
// 3. Vultr Read-Only Collector
// ============================================================================

// VultrCollectorConfig configures the read-only Vultr v2 API collector.
type VultrCollectorConfig struct {
	AccountID     string
	BaseURL       string
	Vault         *security.Vault
	TokenVaultRef string
	HTTPClient    *http.Client
}

// VultrCollector collects Vultr firewall groups/rules and public instance/reserved IPs.
type VultrCollector struct {
	cfg VultrCollectorConfig
}

// NewVultrCollector constructs a read-only VultrCollector.
func NewVultrCollector(cfg VultrCollectorConfig) *VultrCollector {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://api.vultr.com/v2"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &VultrCollector{cfg: cfg}
}

func (c *VultrCollector) ID() string { return CollectorIDVultr }

type vultrFirewallGroupsResponse struct {
	FirewallGroups []struct {
		ID            string `json:"id"`
		Description   string `json:"description"`
		InstanceCount int    `json:"instance_count"`
	} `json:"firewall_groups"`
}

type vultrFirewallRulesResponse struct {
	FirewallRules []struct {
		ID         int    `json:"id"`
		Type       string `json:"type"`
		Direction  string `json:"direction,omitempty"`
		Action     string `json:"action"`
		Protocol   string `json:"protocol"`
		Port       string `json:"port"`
		Subnet     string `json:"subnet"`
		SubnetSize int    `json:"subnet_size"`
		IPType     string `json:"ip_type"`
		Source     string `json:"source"` // cloudflare lets in only the addresses of Cloudflare
		Notes      string `json:"notes"`
	} `json:"firewall_rules"`
}

type vultrInstancesResponse struct {
	Instances []struct {
		ID              string `json:"id"`
		Label           string `json:"label"`
		Region          string `json:"region"`
		MainIP          string `json:"main_ip"`
		V6MainIP        string `json:"v6_main_ip"`
		FirewallGroupID string `json:"firewall_group_id"`
	} `json:"instances"`
}

type vultrReservedIPsResponse struct {
	ReservedIPs []struct {
		ID         string `json:"id"`
		Region     string `json:"region"`
		IPType     string `json:"ip_type"`
		Subnet     string `json:"subnet"`
		InstanceID string `json:"instance_id"`
	} `json:"reserved_ips"`
}

// Collect reads Vultr firewall groups, rules, instances, and reserved IPs using a read-only token.
func (c *VultrCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	token, err := resolveVaultCredential(c.cfg.Vault, c.cfg.TokenVaultRef)
	if err != nil {
		return nil, err
	}

	accountID := strings.TrimSpace(c.cfg.AccountID)
	if accountID == "" {
		accountID = "vultr-default"
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "vultr:" + accountID
	}
	base := strings.TrimRight(strings.TrimSpace(c.cfg.BaseURL), "/")

	var facts []core.Fact
	seenIPs := make(map[string]bool)
	attachedByGroup := make(map[string][]string)

	addIP := func(resID, resName, ip, ver, region, attached string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || ip == "0.0.0.0" || ip == "::" || seenIPs[ip] {
			return
		}
		seenIPs[ip] = true
		facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudPublicIP, "vultr:"+ip, map[string]any{
			"provider":      "vultr",
			"account_id":    accountID,
			"region":        region,
			"resource_id":   resID,
			"resource_name": resName,
			"public_ip":     ip,
			"ip_version":    ver,
			"attached_to":   attached,
		}))
	}

	var instResp vultrInstancesResponse
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, base+"/instances", &instResp); err != nil {
		return nil, err
	}
	for _, inst := range instResp.Instances {
		addIP(inst.ID, inst.Label, inst.MainIP, "ipv4", inst.Region, inst.Label)
		addIP(inst.ID, inst.Label, inst.V6MainIP, "ipv6", inst.Region, inst.Label)
		if inst.FirewallGroupID != "" {
			attachedByGroup[inst.FirewallGroupID] = mergeUniqueStrings(attachedByGroup[inst.FirewallGroupID], []string{inst.ID})
		}
	}

	var rsvResp vultrReservedIPsResponse
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, base+"/reserved-ips", &rsvResp); err == nil {
		for _, r := range rsvResp.ReservedIPs {
			ver := "ipv4"
			if strings.EqualFold(r.IPType, "v6") {
				ver = "ipv6"
			}
			addIP(r.ID, r.ID, r.Subnet, ver, r.Region, r.InstanceID)
		}
	}

	var fgResp vultrFirewallGroupsResponse
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, base+"/firewalls", &fgResp); err != nil {
		return nil, err
	}
	for _, fg := range fgResp.FirewallGroups {
		var rulesResp vultrFirewallRulesResponse
		if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, fmt.Sprintf("%s/firewalls/%s/rules", base, url.PathEscape(fg.ID)), &rulesResp); err != nil {
			return nil, err
		}
		attached := attachedByGroup[fg.ID]
		if len(attached) == 0 && fg.InstanceCount > 0 {
			attached = []string{fmt.Sprintf("%d-instances", fg.InstanceCount)}
		}
		for rIdx, r := range rulesResp.FirewallRules {
			action := strings.ToLower(strings.TrimSpace(r.Action))
			if action == "" || action == "accept" {
				action = "allow"
			} else if action == "drop" {
				action = "deny"
			}
			dir := "inbound"
			if strings.EqualFold(r.Direction, "outbound") || strings.EqualFold(r.Direction, "out") {
				dir = "outbound"
			}
			cidr := formatVultrCIDR(r.Subnet, r.SubnetSize, r.IPType)
			if r.Source != "" {
				cidr = r.Source
			}
			proto := normalizeSimpleProto(r.Protocol)
			fromPort, toPort := parsePortRangeString(strings.ReplaceAll(r.Port, ":", "-"))
			key := fmt.Sprintf("vultr:%s:%s:%d:%s", fg.ID, dir, rIdx, cidr)
			facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudFirewallRule, key, map[string]any{
				"provider":         "vultr",
				"account_id":       accountID,
				"firewall_id":      fg.ID,
				"firewall_name":    fg.Description,
				"direction":        dir,
				"protocol":         proto,
				"from_port":        fromPort,
				"to_port":          toPort,
				"cidr":             cidr,
				"open_to_world":    IsWorldOpenCIDR(cidr),
				"rule_number":      r.ID,
				"rule_ports":       r.Port,
				"rule_description": r.Notes,
				"action":           action,
				"attached_targets": attached,
				"unattached":       fg.InstanceCount == 0 && len(attached) == 0,
			}))
		}
	}

	return facts, nil
}

func formatVultrCIDR(subnet string, size int, ipType string) string {
	trimmed := strings.TrimSpace(subnet)
	if size == 0 {
		if strings.EqualFold(ipType, "v6") || strings.Contains(trimmed, ":") {
			return "::/0"
		}
		return "0.0.0.0/0"
	}
	if strings.Contains(trimmed, "/") {
		return trimmed
	}
	if trimmed == "" {
		if strings.EqualFold(ipType, "v6") {
			return "::/0"
		}
		return "0.0.0.0/0"
	}
	return fmt.Sprintf("%s/%d", trimmed, size)
}

func normalizeSimpleProto(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" || p == "any" || p == "all" || p == "-1" {
		return "all"
	}
	return p
}

// ============================================================================
// 4. Google Cloud Platform (GCP) Read-Only Collector
// ============================================================================

// GCPCollectorConfig configures the read-only GCP Compute & IAM collector.
type GCPCollectorConfig struct {
	ProjectID      string
	ComputeBaseURL string
	IAMBaseURL     string
	Vault          *security.Vault
	TokenVaultRef  string
	HTTPClient     *http.Client
	Now            func() time.Time
}

// GCPCollector collects GCP VPC firewall rules, external Compute IPs, IAM service-account key metadata,
// and Workload Identity Federation (STS/OIDC) posture. Raw privateKeyData is never decoded or stored.
type GCPCollector struct {
	cfg GCPCollectorConfig
}

// NewGCPCollector constructs a read-only GCPCollector.
func NewGCPCollector(cfg GCPCollectorConfig) *GCPCollector {
	if strings.TrimSpace(cfg.ComputeBaseURL) == "" {
		cfg.ComputeBaseURL = "https://compute.googleapis.com/compute/v1"
	}
	if strings.TrimSpace(cfg.IAMBaseURL) == "" {
		cfg.IAMBaseURL = "https://iam.googleapis.com/v1"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &GCPCollector{cfg: cfg}
}

func (c *GCPCollector) ID() string { return CollectorIDGCP }

type gcpFirewallsResponse struct {
	Items []struct {
		ID                    string     `json:"id"`
		Name                  string     `json:"name"`
		Direction             string     `json:"direction"`
		Network               string     `json:"network"`
		Priority              *int       `json:"priority"`
		Disabled              bool       `json:"disabled"`
		SourceRanges          []string   `json:"sourceRanges"`
		SourceTags            []string   `json:"sourceTags"`
		SourceServiceAccounts []string   `json:"sourceServiceAccounts"`
		DestinationRanges     []string   `json:"destinationRanges"`
		TargetTags            []string   `json:"targetTags"`
		TargetServiceAccounts []string   `json:"targetServiceAccounts"`
		Allowed               []gcpPorts `json:"allowed"`
		Denied                []gcpPorts `json:"denied"`
	} `json:"items"`
}

type gcpPorts struct {
	IPProtocol string   `json:"IPProtocol"`
	Ports      []string `json:"ports"`
}

// denies reports whether a rule for the whole network keeps out what another rule lets in. The lower number goes first,
// and of two equal numbers the one that denies: https://cloud.google.com/firewall/docs/firewalls#priority_order_for_firewall_rules
func (r gcpFirewallsResponse) denies(network string, priority int, proto string, from, to int, cidr string) bool {
	for _, fw := range r.Items {
		if fw.Disabled || !strings.EqualFold(fw.Direction, "INGRESS") || gcpPath(fw.Network) != gcpPath(network) || gcpPriority(fw.Priority) > priority ||
			len(fw.TargetTags)+len(fw.TargetServiceAccounts) > 0 || !slices.Contains(fw.SourceRanges, cidr) {
			continue
		}
		for _, d := range fw.Denied {
			if p := normalizeSimpleProto(d.IPProtocol); p != "all" && p != proto {
				continue
			}
			if len(d.Ports) == 0 || slices.ContainsFunc(d.Ports, func(ports string) bool {
				lo, hi := parsePortRangeString(ports)
				return lo <= from && to <= hi
			}) {
				return true
			}
		}
	}
	return false
}

// gcpPath returns the part of a link to a resource that names it, and not the version of the API.
func gcpPath(link string) string {
	_, path, _ := strings.Cut(link, "/projects/")
	return cmp.Or(path, link)
}

func gcpPriority(p *int) int {
	if p == nil {
		return 1000
	}
	return *p
}

type gcpAggregatedInstancesResponse struct {
	Items map[string]struct {
		Instances []struct {
			ID                string         `json:"id"`
			Name              string         `json:"name"`
			NetworkInterfaces []gcpInterface `json:"networkInterfaces"`
			Tags              struct {
				Items []string `json:"items"`
			} `json:"tags"`
			ServiceAccounts []gcpAccount `json:"serviceAccounts"`
		} `json:"instances"`
	} `json:"items"`
}

type gcpInterface struct {
	Network       string `json:"network"`
	AccessConfigs []struct {
		NatIP string `json:"natIP"`
	} `json:"accessConfigs"`
	Ipv6AccessConfigs []struct {
		ExternalIpv6 string `json:"externalIpv6"`
	} `json:"ipv6AccessConfigs"`
}

type gcpAccount struct {
	Email string `json:"email"`
}

type gcpServiceAccountsResponse struct {
	Accounts []struct {
		Name     string `json:"name"`
		Email    string `json:"email"`
		Disabled bool   `json:"disabled"`
	} `json:"accounts"`
}

// gcpServiceAccountKeysResponse intentionally omits privateKeyData so raw key material is never parsed.
type gcpServiceAccountKeysResponse struct {
	Keys []struct {
		Name            string `json:"name"`
		ValidAfterTime  string `json:"validAfterTime"`
		ValidBeforeTime string `json:"validBeforeTime"`
		KeyType         string `json:"keyType"`
		Disabled        bool   `json:"disabled"`
	} `json:"keys"`
}

type gcpWorkloadIdentityPoolsResponse struct {
	WorkloadIdentityPools []struct {
		Name     string `json:"name"`
		State    string `json:"state"`
		Disabled bool   `json:"disabled"`
	} `json:"workloadIdentityPools"`
}

// Collect reads GCP VPC firewalls, external IPs, service account key metadata, and Workload Identity Pools.
func (c *GCPCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	token, err := resolveVaultCredential(c.cfg.Vault, c.cfg.TokenVaultRef)
	if err != nil {
		return nil, err
	}

	project := strings.TrimSpace(c.cfg.ProjectID)
	if project == "" {
		return nil, fmt.Errorf("cloud: gcp project_id is required")
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "gcp:" + project
	}
	computeBase := strings.TrimRight(strings.TrimSpace(c.cfg.ComputeBaseURL), "/")
	iamBase := strings.TrimRight(strings.TrimSpace(c.cfg.IAMBaseURL), "/")
	now := c.cfg.Now().UTC()

	var facts []core.Fact

	// 1. Compute instances -> external IP inventory + active target tag map.
	var instResp gcpAggregatedInstancesResponse
	seenIPs := make(map[string]bool)

	instURL := fmt.Sprintf("%s/projects/%s/aggregated/instances", computeBase, url.PathEscape(project))
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, instURL, &instResp); err != nil {
		return nil, err
	}
	for zoneKey, bucket := range instResp.Items {
		zone := strings.TrimPrefix(zoneKey, "zones/")
		for _, inst := range bucket.Instances {
			for _, nic := range inst.NetworkInterfaces {
				for _, ac := range nic.AccessConfigs {
					ip := strings.TrimSpace(ac.NatIP)
					if ip != "" && !seenIPs[ip] {
						seenIPs[ip] = true
						facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudPublicIP, "gcp:"+ip, map[string]any{
							"provider":      "gcp",
							"account_id":    project,
							"project_id":    project,
							"region":        zone,
							"resource_id":   inst.ID,
							"resource_name": inst.Name,
							"public_ip":     ip,
							"ip_version":    "ipv4",
							"attached_to":   inst.Name,
						}))
					}
				}
				for _, ac6 := range nic.Ipv6AccessConfigs {
					ip := strings.TrimSpace(ac6.ExternalIpv6)
					if ip != "" && !seenIPs[ip] {
						seenIPs[ip] = true
						facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudPublicIP, "gcp:"+ip, map[string]any{
							"provider":      "gcp",
							"account_id":    project,
							"project_id":    project,
							"region":        zone,
							"resource_id":   inst.ID,
							"resource_name": inst.Name,
							"public_ip":     ip,
							"ip_version":    "ipv6",
							"attached_to":   inst.Name,
						}))
					}
				}
			}
		}
	}

	// 2. VPC Firewall rules (INGRESS & EGRESS).
	var fwResp gcpFirewallsResponse
	fwURL := fmt.Sprintf("%s/projects/%s/global/firewalls", computeBase, url.PathEscape(project))
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, fwURL, &fwResp); err != nil {
		return nil, err
	}
	for _, fw := range fwResp.Items {
		if fw.Disabled {
			continue
		}
		dir := "inbound"
		ranges := fw.SourceRanges
		if strings.EqualFold(fw.Direction, "EGRESS") || strings.EqualFold(fw.Direction, "outbound") {
			dir = "outbound"
			ranges = fw.DestinationRanges
			if len(ranges) == 0 {
				ranges = []string{"0.0.0.0/0"}
			}
		}
		var attached []string
		for _, bucket := range instResp.Items {
			for _, inst := range bucket.Instances {
				// A rule is for one network, and there for all of it or for what has a tag or runs as a service account.
				in := fw.Network == "" || slices.ContainsFunc(inst.NetworkInterfaces, func(nic gcpInterface) bool {
					return nic.Network == "" || gcpPath(nic.Network) == gcpPath(fw.Network)
				})
				meant := len(fw.TargetTags)+len(fw.TargetServiceAccounts) == 0 ||
					slices.ContainsFunc(inst.Tags.Items, func(tag string) bool { return slices.Contains(fw.TargetTags, tag) }) ||
					slices.ContainsFunc(inst.ServiceAccounts, func(a gcpAccount) bool { return slices.Contains(fw.TargetServiceAccounts, a.Email) })
				if in && meant {
					attached = mergeUniqueStrings(attached, []string{inst.Name})
				}
			}
		}
		slices.Sort(attached)
		fwID := fw.ID
		if fwID == "" {
			fwID = fw.Name
		}

		var allowed []string // as gcloud writes them
		for _, a := range fw.Allowed {
			if len(a.Ports) == 0 {
				allowed = append(allowed, a.IPProtocol)
			}
			for _, p := range a.Ports {
				allowed = append(allowed, a.IPProtocol+":"+p)
			}
		}
		sources := slices.Concat(ranges, fw.SourceTags, fw.SourceServiceAccounts)
		for aIdx, allow := range fw.Allowed {
			proto := normalizeSimpleProto(allow.IPProtocol)
			portSpecs := allow.Ports
			if len(portSpecs) == 0 {
				portSpecs = []string{"all"}
			}
			for pIdx, ps := range portSpecs {
				fromPort, toPort := parsePortRangeString(ps)
				for cIdx, cidr := range ranges {
					cidr = strings.TrimSpace(cidr)
					if cidr == "" {
						continue
					}
					key := fmt.Sprintf("gcp:%s:%s:%d:%d:%d:%s", fwID, dir, aIdx, pIdx, cIdx, cidr)
					facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudFirewallRule, key, map[string]any{
						"provider":         "gcp",
						"account_id":       project,
						"project_id":       project,
						"firewall_id":      fwID,
						"firewall_name":    fw.Name,
						"direction":        dir,
						"protocol":         proto,
						"from_port":        fromPort,
						"to_port":          toPort,
						"cidr":             cidr,
						"open_to_world":    IsWorldOpenCIDR(cidr),
						"rule_sources":     sources,
						"rule_ports":       ps,
						"rule_allowed":     allowed,
						"action":           "allow",
						"attached_targets": attached,
						"unattached":       len(attached) == 0,
						"overruled":        dir == "inbound" && fwResp.denies(fw.Network, gcpPriority(fw.Priority), proto, fromPort, toPort, cidr),
					}))
				}
			}
		}
	}

	// 3. Workload Identity Pools (OIDC / STS short-lived federation).
	var activePools []string
	var wipResp gcpWorkloadIdentityPoolsResponse
	wipURL := fmt.Sprintf("%s/projects/%s/locations/global/workloadIdentityPools", iamBase, url.PathEscape(project))
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, wipURL, &wipResp); err == nil {
		for _, pool := range wipResp.WorkloadIdentityPools {
			if !pool.Disabled && !strings.EqualFold(pool.State, "DELETED") {
				activePools = append(activePools, pool.Name)
			}
		}
	}
	stsOIDCEnabled := len(activePools) > 0

	// 4. IAM Service Accounts & USER_MANAGED Key Metadata (zero raw private key values).
	var saResp gcpServiceAccountsResponse
	saURL := fmt.Sprintf("%s/projects/%s/serviceAccounts", iamBase, url.PathEscape(project))
	activeUserManagedKeys := 0
	if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, saURL, &saResp); err == nil {
		for _, sa := range saResp.Accounts {
			email := strings.TrimSpace(sa.Email)
			if email == "" {
				continue
			}
			var keysResp gcpServiceAccountKeysResponse
			keysURL := fmt.Sprintf("%s/projects/%s/serviceAccounts/%s/keys?keyTypes=USER_MANAGED",
				iamBase, url.PathEscape(project), url.PathEscape(email))
			if err := doBearerJSONGet(ctx, c.cfg.HTTPClient, token, keysURL, &keysResp); err != nil {
				continue
			}
			for _, k := range keysResp.Keys {
				if k.KeyType != "" && !strings.EqualFold(k.KeyType, "USER_MANAGED") {
					continue
				}
				active := !sa.Disabled && !k.Disabled
				if strings.TrimSpace(k.ValidBeforeTime) != "" {
					if exp, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(k.ValidBeforeTime)); parseErr == nil && !now.Before(exp) {
						active = false
					}
				}
				if active {
					activeUserManagedKeys++
				}
				ageDays := computeAgeDays(k.ValidAfterTime, now)
				maskedID := MaskAccessKeyID(k.Name)
				fp := KeyIDFingerprint(k.Name)
				factKey := fmt.Sprintf("gcp:%s:%s:%s", project, email, fp[:16])

				facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudIAMAccessKey, factKey, map[string]any{
					"provider":         "gcp",
					"account_id":       project,
					"project_id":       project,
					"username":         email,
					"email":            email,
					"key_id":           maskedID,
					"key_fingerprint":  fp,
					"active":           active,
					"created_at":       strings.TrimSpace(k.ValidAfterTime),
					"age_days":         ageDays,
					"last_used_days":   -1,
					"sts_oidc_enabled": stsOIDCEnabled,
				}))
			}
		}
	}

	facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudIAMFederation, "gcp:"+project, map[string]any{
		"provider":              "gcp",
		"account_id":            project,
		"project_id":            project,
		"sts_oidc_enabled":      stsOIDCEnabled,
		"oidc_providers":        activePools,
		"federated_roles_count": len(activePools),
		"long_lived_keys_count": activeUserManagedKeys,
	}))

	return facts, nil
}
