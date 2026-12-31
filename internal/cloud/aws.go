package cloud

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	// CollectorIDAWS is the plugin ID for the read-only AWS security group, public IP, and IAM collector.
	CollectorIDAWS = "cloud.aws"
	// CollectorIDHetzner is the plugin ID for the read-only Hetzner Cloud collector.
	CollectorIDHetzner = "cloud.hetzner"
	// CollectorIDDigitalOcean is the plugin ID for the read-only DigitalOcean collector.
	CollectorIDDigitalOcean = "cloud.digitalocean"
	// CollectorIDVultr is the plugin ID for the read-only Vultr collector.
	CollectorIDVultr = "cloud.vultr"
	// CollectorIDGCP is the plugin ID for the read-only Google Cloud Platform collector.
	CollectorIDGCP = "cloud.gcp"

	// FactKindCloudFirewallRule represents a normalized cloud security group or firewall rule.
	FactKindCloudFirewallRule = "cloud.firewall_rule"
	// FactKindCloudPublicIP represents a discovered public IPv4 or IPv6 address in a cloud account.
	FactKindCloudPublicIP = "cloud.public_ip"
	// FactKindCloudIAMAccessKey represents metadata-only observations for a cloud IAM access key.
	// Secret access key material is never requested, parsed, or stored.
	FactKindCloudIAMAccessKey = "cloud.iam_access_key"
	// FactKindCloudIAMFederation represents account-level STS / OIDC Workload Identity federation posture.
	FactKindCloudIAMFederation = "cloud.iam_federation"
	// FactKindCloudIAMUser represents a cloud IAM console or programmatic principal and its MFA posture.
	FactKindCloudIAMUser = "cloud.iam_user"

	maxCloudResponseBytes = 4 << 20 // 4 MiB safety cap per read-only API response
)

var (
	// ErrMissingVault is returned when a cloud/IdP collector is invoked without an unlocked Vault.
	ErrMissingVault = errors.New("cloud: encrypted vault is required to resolve read-only API credentials")
	// ErrMissingVaultRef is returned when a collector configuration omits the Vault key reference.
	ErrMissingVaultRef = errors.New("cloud: vault credential reference cannot be empty")
)

// MaskAccessKeyID masks long-lived cloud key identifiers (such as 20-char AKIA/ASIA IDs) to
// "<prefix4>...<suffix4>" so raw key patterns are never emitted while remaining identifiable to operators.
func MaskAccessKeyID(rawKeyID string) string {
	trimmed := strings.TrimSpace(rawKeyID)
	if trimmed == "" {
		return ""
	}
	if idx := strings.LastIndex(trimmed, "/"); idx >= 0 && idx+1 < len(trimmed) {
		trimmed = trimmed[idx+1:]
	}
	if len(trimmed) <= 8 {
		return trimmed[:2] + "..." + trimmed[len(trimmed)-2:]
	}
	return trimmed[:4] + "..." + trimmed[len(trimmed)-4:]
}

// KeyIDFingerprint computes a deterministic SHA-256 hex digest of a key identifier for deduplication.
func KeyIDFingerprint(rawKeyID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawKeyID)))
	return hex.EncodeToString(sum[:])
}

func resolveVaultCredential(vault *security.Vault, ref string) (string, error) {
	trimmedRef := strings.TrimSpace(ref)
	if trimmedRef == "" {
		return "", ErrMissingVaultRef
	}
	if vault == nil {
		return "", ErrMissingVault
	}
	val, err := vault.Get(trimmedRef)
	if err != nil {
		return "", fmt.Errorf("cloud: resolve vault key %q: %w", trimmedRef, err)
	}
	trimmedVal := strings.TrimSpace(val)
	if trimmedVal == "" {
		return "", fmt.Errorf("cloud: empty credential stored under vault key %q", trimmedRef)
	}
	return trimmedVal, nil
}

// AWSCollectorConfig configures the read-only AWS security group, public IP, and IAM metadata collector.
type AWSCollectorConfig struct {
	AccountID            string
	Region               string
	EC2BaseURL           string
	IAMBaseURL           string
	Vault                *security.Vault
	AccessKeyIDVaultRef  string
	SecretKeyVaultRef    string
	SessionTokenVaultRef string
	BearerTokenVaultRef  string
	HTTPClient           *http.Client
	Now                  func() time.Time
}

// AWSCollector collects read-only EC2 security group rules, public IPs, and IAM access key / MFA / OIDC metadata.
type AWSCollector struct {
	cfg AWSCollectorConfig
}

// NewAWSCollector constructs a read-only AWSCollector with safe defaults.
func NewAWSCollector(cfg AWSCollectorConfig) *AWSCollector {
	if strings.TrimSpace(cfg.Region) == "" {
		cfg.Region = "us-east-1"
	}
	if strings.TrimSpace(cfg.EC2BaseURL) == "" {
		cfg.EC2BaseURL = fmt.Sprintf("https://ec2.%s.amazonaws.com", cfg.Region)
	}
	if strings.TrimSpace(cfg.IAMBaseURL) == "" {
		cfg.IAMBaseURL = "https://iam.amazonaws.com"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &AWSCollector{cfg: cfg}
}

func (c *AWSCollector) ID() string { return CollectorIDAWS }

type awsResolvedCreds struct {
	accessKeyID  string
	secretKey    string
	sessionToken string
	bearerToken  string
}

func (c *AWSCollector) resolveCreds() (awsResolvedCreds, error) {
	if strings.TrimSpace(c.cfg.BearerTokenVaultRef) != "" {
		tok, err := resolveVaultCredential(c.cfg.Vault, c.cfg.BearerTokenVaultRef)
		if err != nil {
			return awsResolvedCreds{}, err
		}
		return awsResolvedCreds{bearerToken: tok}, nil
	}
	ak, err := resolveVaultCredential(c.cfg.Vault, c.cfg.AccessKeyIDVaultRef)
	if err != nil {
		return awsResolvedCreds{}, err
	}
	sk, err := resolveVaultCredential(c.cfg.Vault, c.cfg.SecretKeyVaultRef)
	if err != nil {
		return awsResolvedCreds{}, err
	}
	var st string
	if strings.TrimSpace(c.cfg.SessionTokenVaultRef) != "" {
		st, err = resolveVaultCredential(c.cfg.Vault, c.cfg.SessionTokenVaultRef)
		if err != nil {
			return awsResolvedCreds{}, err
		}
	}
	return awsResolvedCreds{
		accessKeyID:  ak,
		secretKey:    sk,
		sessionToken: st,
	}, nil
}

// Collect performs strictly read-only AWS Describe/List calls and emits normalized cloud.* facts.
func (c *AWSCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	creds, err := c.resolveCreds()
	if err != nil {
		return nil, err
	}

	accountID := strings.TrimSpace(c.cfg.AccountID)
	if accountID == "" {
		accountID = "aws-default"
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "aws:" + accountID
	}
	now := c.cfg.Now().UTC()

	var facts []core.Fact

	// 1. EC2 Security Groups (inbound & outbound 0.0.0.0/0 and ::/0) + Public IPs from instances/EIPs.
	ipFacts, attachedSGTargets, err := c.collectEC2PublicIPs(ctx, creds, targetID, accountID)
	if err != nil {
		return nil, err
	}
	facts = append(facts, ipFacts...)

	sgFacts, err := c.collectEC2SecurityGroups(ctx, creds, targetID, accountID, attachedSGTargets)
	if err != nil {
		return nil, err
	}
	facts = append(facts, sgFacts...)

	// 2. IAM OIDC / STS federation + Users + MFA + Access Key metadata (never secret keys).
	iamFacts, err := c.collectIAMMetadata(ctx, creds, targetID, accountID, now)
	if err != nil {
		return nil, err
	}
	facts = append(facts, iamFacts...)

	return facts, nil
}

func (c *AWSCollector) doReadOnlyQuery(ctx context.Context, creds awsResolvedCreds, baseURL, service string, params url.Values) ([]byte, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(baseURL), "/") + "/")
	if err != nil {
		return nil, fmt.Errorf("cloud: invalid aws endpoint: %w", err)
	}
	u.RawQuery = params.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/xml, text/xml")
	req.Header.Set("User-Agent", "kyuu-readonly-collector/0.3")

	now := c.cfg.Now().UTC()
	if creds.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+creds.bearerToken)
	} else {
		signAWSSigV4GET(req, creds, c.cfg.Region, service, now)
	}

	resp, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cloud: aws %s %s request failed: %w", service, params.Get("Action"), err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCloudResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("cloud: read aws %s response: %w", service, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, awsStatusError{service, params.Get("Action"), resp.StatusCode}
	}
	return body, nil
}

type awsStatusError struct {
	service, action string
	status          int
}

func (e awsStatusError) Error() string {
	return fmt.Sprintf("cloud: aws %s action %s returned status %d", e.service, e.action, e.status)
}

// signAWSSigV4GET signs a read-only GET request with AWS Signature Version 4 using stdlib crypto/hmac.
func signAWSSigV4GET(req *http.Request, creds awsResolvedCreds, region, service string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")

	req.Header.Set("X-Amz-Date", amzDate)
	if creds.sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.sessionToken)
	}

	host := req.URL.Host
	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}

	query := req.URL.Query()
	queryKeys := make([]string, 0, len(query))
	for k := range query {
		queryKeys = append(queryKeys, k)
	}
	sort.Strings(queryKeys)
	var canonicalQueryParts []string
	for _, k := range queryKeys {
		vals := append([]string(nil), query[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			canonicalQueryParts = append(canonicalQueryParts, awsPercentEncode(k)+"="+awsPercentEncode(v))
		}
	}
	canonicalQuery := strings.Join(canonicalQueryParts, "&")

	signedHeadersList := []string{"host", "x-amz-date"}
	canonicalHeaders := "host:" + host + "\n" + "x-amz-date:" + amzDate + "\n"
	if creds.sessionToken != "" {
		signedHeadersList = append(signedHeadersList, "x-amz-security-token")
		canonicalHeaders += "x-amz-security-token:" + creds.sessionToken + "\n"
	}
	signedHeaders := strings.Join(signedHeadersList, ";")

	emptyPayloadHash := sha256Hex("")
	req.Header.Set("X-Amz-Content-Sha256", emptyPayloadHash)

	canonicalReq := strings.Join([]string{
		http.MethodGet,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		emptyPayloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex(canonicalReq),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+creds.secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		creds.accessKeyID, credentialScope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func awsPercentEncode(s string) string {
	encoded := url.QueryEscape(s)
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	encoded = strings.ReplaceAll(encoded, "*", "%2A")
	encoded = strings.ReplaceAll(encoded, "%7E", "~")
	return encoded
}

// AWS EC2 JSON & XML wire structs (supporting both AWS Query XML and JSON proxy/fixture responses).

type awsSecurityGroupsEnvelope struct {
	SecurityGroups []awsSecurityGroupJSON `json:"SecurityGroups"`
}

type awsSecurityGroupJSON struct {
	GroupID             string          `json:"GroupId"`
	GroupName           string          `json:"GroupName"`
	VpcID               string          `json:"VpcId"`
	IpPermissions       []awsIPPermJSON `json:"IpPermissions"`
	IpPermissionsEgress []awsIPPermJSON `json:"IpPermissionsEgress"`
	AttachedTargets     []string        `json:"AttachedTargets,omitempty"`
}

type awsIPPermJSON struct {
	IpProtocol string           `json:"IpProtocol"`
	FromPort   int              `json:"FromPort"`
	ToPort     int              `json:"ToPort"`
	IpRanges   []awsIPRangeJSON `json:"IpRanges"`
	Ipv6Ranges []awsIPv6JSON    `json:"Ipv6Ranges"`
}

type awsIPRangeJSON struct {
	CidrIp      string `json:"CidrIp"`
	Description string `json:"Description"`
}

type awsIPv6JSON struct {
	CidrIpv6    string `json:"CidrIpv6"`
	Description string `json:"Description"`
}

type awsDescribeSecurityGroupsXML struct {
	XMLName          xml.Name              `xml:"DescribeSecurityGroupsResponse"`
	SecurityGroupSet []awsSecurityGroupXML `xml:"securityGroupInfo>item"`
}

type awsSecurityGroupXML struct {
	GroupID       string         `xml:"groupId"`
	GroupName     string         `xml:"groupName"`
	VpcID         string         `xml:"vpcId"`
	IngressPerms  []awsIPPermXML `xml:"ipPermissions>item"`
	OutboundPerms []awsIPPermXML `xml:"ipPermissionsEgress>item"`
}

type awsIPPermXML struct {
	IpProtocol string `xml:"ipProtocol"`
	FromPort   int    `xml:"fromPort"`
	ToPort     int    `xml:"toPort"`
	V4         []struct {
		CIDR        string `xml:"cidrIp"`
		Description string `xml:"description"`
	} `xml:"ipRanges>item"`
	V6 []struct {
		CIDR        string `xml:"cidrIpv6"`
		Description string `xml:"description"`
	} `xml:"ipv6Ranges>item"`
}

func (c *AWSCollector) collectEC2SecurityGroups(
	ctx context.Context,
	creds awsResolvedCreds,
	targetID, accountID string,
	attachedBySG map[string][]string,
) ([]core.Fact, error) {
	q := url.Values{}
	q.Set("Action", "DescribeSecurityGroups")
	q.Set("Version", "2016-11-15")

	raw, err := c.doReadOnlyQuery(ctx, creds, c.cfg.EC2BaseURL, "ec2", q)
	if err != nil {
		return nil, err
	}

	var groups []awsSecurityGroupJSON
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "<") {
		var parsed awsDescribeSecurityGroupsXML
		if err := xml.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("cloud: parse aws DescribeSecurityGroups xml: %w", err)
		}
		for _, g := range parsed.SecurityGroupSet {
			groups = append(groups, awsSecurityGroupJSON{
				GroupID:             g.GroupID,
				GroupName:           g.GroupName,
				VpcID:               g.VpcID,
				IpPermissions:       convertXMLPerms(g.IngressPerms),
				IpPermissionsEgress: convertXMLPerms(g.OutboundPerms),
			})
		}
	} else {
		var parsed awsSecurityGroupsEnvelope
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("cloud: parse aws DescribeSecurityGroups json: %w", err)
		}
		groups = parsed.SecurityGroups
	}

	used, known := c.usedSecurityGroups(ctx, creds)
	var facts []core.Fact
	for _, sg := range groups {
		attached := sg.AttachedTargets
		if extra := attachedBySG[sg.GroupID]; len(extra) > 0 {
			attached = mergeUniqueStrings(attached, extra)
		}
		rules := append(buildAWSFirewallFacts(c.ID(), targetID, accountID, c.cfg.Region, sg.GroupID, sg.GroupName, "inbound", sg.IpPermissions, attached),
			buildAWSFirewallFacts(c.ID(), targetID, accountID, c.cfg.Region, sg.GroupID, sg.GroupName, "outbound", sg.IpPermissionsEgress, attached)...)
		for _, f := range rules {
			if known {
				f.Data["unattached"] = len(attached) == 0 && !used[sg.GroupID]
			}
		}
		facts = append(facts, rules...)
	}
	return facts, nil
}

// usedSecurityGroups returns the security groups that a network interface has. Servers, databases, load balancers and
// functions all have one. known is false when AWS does not let the key read them, or has more than it lists at once.
func (c *AWSCollector) usedSecurityGroups(ctx context.Context, creds awsResolvedCreds) (used map[string]bool, known bool) {
	raw, err := c.doReadOnlyQuery(ctx, creds, c.cfg.EC2BaseURL, "ec2", url.Values{"Action": {"DescribeNetworkInterfaces"}, "Version": {"2016-11-15"}})
	if err != nil {
		return nil, false
	}
	var parsed struct {
		XMLName    xml.Name `xml:"DescribeNetworkInterfacesResponse"`
		Interfaces *struct {
			Items []struct {
				Groups []string `xml:"groupSet>item>groupId"`
			} `xml:"item"`
		} `xml:"networkInterfaceSet"`
		NextToken string `xml:"nextToken"`
	}
	if xml.Unmarshal(raw, &parsed) != nil || parsed.Interfaces == nil || parsed.NextToken != "" {
		return nil, false
	}
	used = map[string]bool{}
	for _, i := range parsed.Interfaces.Items {
		for _, id := range i.Groups {
			used[id] = true
		}
	}
	return used, true
}

func convertXMLPerms(in []awsIPPermXML) []awsIPPermJSON {
	out := make([]awsIPPermJSON, 0, len(in))
	for _, p := range in {
		item := awsIPPermJSON{
			IpProtocol: p.IpProtocol,
			FromPort:   p.FromPort,
			ToPort:     p.ToPort,
		}
		for _, r := range p.V4 {
			item.IpRanges = append(item.IpRanges, awsIPRangeJSON{CidrIp: r.CIDR, Description: r.Description})
		}
		for _, r := range p.V6 {
			item.Ipv6Ranges = append(item.Ipv6Ranges, awsIPv6JSON{CidrIpv6: r.CIDR, Description: r.Description})
		}
		out = append(out, item)
	}
	return out
}

func buildAWSFirewallFacts(
	collectorID, targetID, accountID, region, sgID, sgName, direction string,
	perms []awsIPPermJSON,
	attached []string,
) []core.Fact {
	var facts []core.Fact
	for idx, p := range perms {
		proto, fromPort, toPort := normalizeAWSProtocolPorts(p.IpProtocol, p.FromPort, p.ToPort)
		var cidrs, about []string
		for _, r := range p.IpRanges {
			if c := strings.TrimSpace(r.CidrIp); c != "" {
				cidrs, about = append(cidrs, c), append(about, r.Description)
			}
		}
		for _, r := range p.Ipv6Ranges {
			if c := strings.TrimSpace(r.CidrIpv6); c != "" {
				cidrs, about = append(cidrs, c), append(about, r.Description)
			}
		}
		for cIdx, cidr := range cidrs {
			key := fmt.Sprintf("aws:%s:%s:%d:%d:%s", sgID, direction, idx, cIdx, cidr)
			facts = append(facts, core.NewFact(collectorID, targetID, FactKindCloudFirewallRule, key, map[string]any{
				"provider":         "aws",
				"account_id":       accountID,
				"region":           region,
				"firewall_id":      sgID,
				"firewall_name":    sgName,
				"direction":        direction,
				"protocol":         proto,
				"from_port":        fromPort,
				"to_port":          toPort,
				"cidr":             cidr,
				"open_to_world":    IsWorldOpenCIDR(cidr),
				"rule_description": about[cIdx],
				"action":           "allow",
				"attached_targets": attached,
			}))
		}
	}
	return facts
}

func normalizeAWSProtocolPorts(rawProto string, fromPort, toPort int) (string, int, int) {
	p := strings.ToLower(strings.TrimSpace(rawProto))
	if p == "-1" || p == "all" || p == "" {
		return "all", 0, 65535
	}
	if fromPort <= 0 && toPort <= 0 {
		return p, 0, 65535
	}
	if toPort < fromPort {
		toPort = fromPort
	}
	return p, fromPort, toPort
}

type awsAddressesEnvelope struct {
	Addresses []struct {
		AllocationID string `json:"AllocationId"`
		PublicIP     string `json:"PublicIp"`
		InstanceID   string `json:"InstanceId"`
	} `json:"Addresses"`
	Reservations []struct {
		Instances []struct {
			InstanceID       string   `json:"InstanceId"`
			PublicIPAddress  string   `json:"PublicIpAddress"`
			Ipv6Address      string   `json:"Ipv6Address"`
			SecurityGroupIDs []string `json:"SecurityGroupIds"`
			SecurityGroups   []struct {
				GroupID string `json:"GroupId"`
			} `json:"SecurityGroups"`
		} `json:"Instances"`
	} `json:"Reservations"`
}

type awsDescribeAddressesXML struct {
	XMLName   xml.Name `xml:"DescribeAddressesResponse"`
	Addresses []struct {
		AllocationID string `xml:"allocationId"`
		PublicIP     string `xml:"publicIp"`
		InstanceID   string `xml:"instanceId"`
	} `xml:"addressesSet>item"`
}

type awsDescribeInstancesXML struct {
	XMLName   xml.Name `xml:"DescribeInstancesResponse"`
	Instances []struct {
		InstanceID     string   `xml:"instanceId"`
		PublicIP       string   `xml:"ipAddress"`
		SecurityGroups []string `xml:"groupSet>item>groupId"`
	} `xml:"reservationSet>item>instancesSet>item"`
}

func (c *AWSCollector) collectEC2PublicIPs(
	ctx context.Context,
	creds awsResolvedCreds,
	targetID, accountID string,
) ([]core.Fact, map[string][]string, error) {
	attachedBySG := make(map[string][]string)
	seenIPs := make(map[string]bool)
	var facts []core.Fact

	addIP := func(resID, ip, version, attached string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seenIPs[ip] {
			return
		}
		seenIPs[ip] = true
		if resID == "" {
			resID = ip
		}
		facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudPublicIP, "aws:"+ip, map[string]any{
			"provider":      "aws",
			"account_id":    accountID,
			"region":        c.cfg.Region,
			"resource_id":   resID,
			"resource_name": resID,
			"public_ip":     ip,
			"ip_version":    version,
			"attached_to":   attached,
		}))
	}

	// DescribeAddresses (Elastic IPs)
	qAddr := url.Values{}
	qAddr.Set("Action", "DescribeAddresses")
	qAddr.Set("Version", "2016-11-15")
	rawAddr, err := c.doReadOnlyQuery(ctx, creds, c.cfg.EC2BaseURL, "ec2", qAddr)
	if err != nil {
		return nil, nil, err
	}
	if strings.HasPrefix(strings.TrimSpace(string(rawAddr)), "<") {
		var parsed awsDescribeAddressesXML
		if err := xml.Unmarshal(rawAddr, &parsed); err != nil {
			return nil, nil, fmt.Errorf("cloud: parse aws DescribeAddresses xml: %w", err)
		}
		for _, a := range parsed.Addresses {
			addIP(a.AllocationID, a.PublicIP, "ipv4", a.InstanceID)
		}
	} else {
		var parsed awsAddressesEnvelope
		if err := json.Unmarshal(rawAddr, &parsed); err != nil {
			return nil, nil, fmt.Errorf("cloud: parse aws DescribeAddresses json: %w", err)
		}
		for _, a := range parsed.Addresses {
			addIP(a.AllocationID, a.PublicIP, "ipv4", a.InstanceID)
		}
	}

	// DescribeInstances (ephemeral public IPs + security group attachments)
	qInst := url.Values{}
	qInst.Set("Action", "DescribeInstances")
	qInst.Set("Version", "2016-11-15")
	rawInst, err := c.doReadOnlyQuery(ctx, creds, c.cfg.EC2BaseURL, "ec2", qInst)
	if err == nil && len(strings.TrimSpace(string(rawInst))) > 0 {
		if strings.HasPrefix(strings.TrimSpace(string(rawInst)), "<") {
			var parsed awsDescribeInstancesXML
			if xml.Unmarshal(rawInst, &parsed) == nil {
				for _, inst := range parsed.Instances {
					addIP(inst.InstanceID, inst.PublicIP, "ipv4", inst.InstanceID)
					for _, sgID := range inst.SecurityGroups {
						if sgID != "" && inst.InstanceID != "" {
							attachedBySG[sgID] = mergeUniqueStrings(attachedBySG[sgID], []string{inst.InstanceID})
						}
					}
				}
			}
		} else {
			var parsed awsAddressesEnvelope
			if json.Unmarshal(rawInst, &parsed) == nil {
				for _, res := range parsed.Reservations {
					for _, inst := range res.Instances {
						addIP(inst.InstanceID, inst.PublicIPAddress, "ipv4", inst.InstanceID)
						addIP(inst.InstanceID, inst.Ipv6Address, "ipv6", inst.InstanceID)
						for _, sgID := range inst.SecurityGroupIDs {
							if sgID != "" && inst.InstanceID != "" {
								attachedBySG[sgID] = mergeUniqueStrings(attachedBySG[sgID], []string{inst.InstanceID})
							}
						}
						for _, sg := range inst.SecurityGroups {
							if sg.GroupID != "" && inst.InstanceID != "" {
								attachedBySG[sg.GroupID] = mergeUniqueStrings(attachedBySG[sg.GroupID], []string{inst.InstanceID})
							}
						}
					}
				}
			}
		}
	}

	return facts, attachedBySG, nil
}

// AWS IAM metadata wire structs — intentionally omit any secret key fields so raw secrets can never be decoded.

type awsIAMJSONEnvelope struct {
	Users []struct {
		UserName         string `json:"UserName"`
		Email            string `json:"Email,omitempty"`
		CreateDate       string `json:"CreateDate,omitempty"`
		PasswordLastUsed string `json:"PasswordLastUsed,omitempty"`
		ConsoleAccess    *bool  `json:"ConsoleAccess,omitempty"`
	} `json:"Users"`
	AccessKeyMetadata []struct {
		UserName     string `json:"UserName"`
		AccessKeyID  string `json:"AccessKeyId"`
		Status       string `json:"Status"`
		CreateDate   string `json:"CreateDate"`
		LastUsedDate string `json:"LastUsedDate,omitempty"`
		AgeDays      *int   `json:"AgeDays,omitempty"`
	} `json:"AccessKeyMetadata"`
	MFADevices []struct {
		UserName     string `json:"UserName"`
		SerialNumber string `json:"SerialNumber"`
	} `json:"MFADevices"`
	OpenIDConnectProviderList []struct {
		Arn string `json:"Arn"`
	} `json:"OpenIDConnectProviderList"`
	Roles []struct {
		RoleName                 string `json:"RoleName"`
		AssumeRolePolicyDocument string `json:"AssumeRolePolicyDocument"`
	} `json:"Roles"`
}

type awsListUsersXML struct {
	XMLName xml.Name `xml:"ListUsersResponse"`
	Users   []struct {
		UserName         string `xml:"UserName"`
		CreateDate       string `xml:"CreateDate"`
		PasswordLastUsed string `xml:"PasswordLastUsed"`
	} `xml:"ListUsersResult>Users>member"`
}

type awsListAccessKeysXML struct {
	XMLName xml.Name `xml:"ListAccessKeysResponse"`
	Keys    []struct {
		UserName    string `xml:"UserName"`
		AccessKeyID string `xml:"AccessKeyId"`
		Status      string `xml:"Status"`
		CreateDate  string `xml:"CreateDate"`
	} `xml:"ListAccessKeysResult>AccessKeyMetadata>member"`
}

type awsListMFADevicesXML struct {
	XMLName xml.Name `xml:"ListMFADevicesResponse"`
	Devices []struct {
		UserName     string `xml:"UserName"`
		SerialNumber string `xml:"SerialNumber"`
	} `xml:"ListMFADevicesResult>MFADevices>member"`
}

type awsListOIDCProvidersXML struct {
	XMLName   xml.Name `xml:"ListOpenIDConnectProvidersResponse"`
	Providers []struct {
		Arn string `xml:"Arn"`
	} `xml:"ListOpenIDConnectProvidersResult>OpenIDConnectProviderList>member"`
}

type awsListRolesXML struct {
	XMLName xml.Name `xml:"ListRolesResponse"`
	Roles   []struct {
		RoleName                 string `xml:"RoleName"`
		AssumeRolePolicyDocument string `xml:"AssumeRolePolicyDocument"`
	} `xml:"ListRolesResult>Roles>member"`
}

type awsKeyLastUsedXML struct {
	Date    string `xml:"GetAccessKeyLastUsedResult>AccessKeyLastUsed>LastUsedDate"`
	Service string `xml:"GetAccessKeyLastUsedResult>AccessKeyLastUsed>ServiceName"`
}

type awsIAMUserMeta struct {
	username      string
	email         string
	consoleAccess bool
}

// hasSecondFactor reports whether a user signs in to the console with a second factor. known is false when AWS does not
// say.
func (c *AWSCollector) hasSecondFactor(ctx context.Context, creds awsResolvedCreds, user string) (has, known bool) {
	raw, err := c.doReadOnlyQuery(ctx, creds, c.cfg.IAMBaseURL, "iam", url.Values{"Action": {"ListMFADevices"}, "UserName": {user}, "Version": {"2010-05-08"}})
	if err != nil {
		return false, false
	}
	if strings.HasPrefix(strings.TrimSpace(string(raw)), "<") {
		var parsed awsListMFADevicesXML
		err = xml.Unmarshal(raw, &parsed)
		return len(parsed.Devices) > 0, err == nil
	}
	var parsed awsIAMJSONEnvelope
	err = json.Unmarshal(raw, &parsed)
	return len(parsed.MFADevices) > 0, err == nil
}

// hasPassword reports whether a user can sign in to the console. The day of the last sign-in stays when the password is
// gone, so it only counts when AWS refuses to say more.
func (c *AWSCollector) hasPassword(ctx context.Context, creds awsResolvedCreds, u awsIAMUserMeta) bool {
	_, err := c.doReadOnlyQuery(ctx, creds, c.cfg.IAMBaseURL, "iam", url.Values{"Action": {"GetLoginProfile"}, "UserName": {u.username}, "Version": {"2010-05-08"}})
	var refused awsStatusError
	if errors.As(err, &refused) && refused.status == http.StatusNotFound {
		return false
	}
	return err == nil || u.consoleAccess
}

// keyUse adds to the data of a key when something last used it, as far as AWS says.
func (c *AWSCollector) keyUse(ctx context.Context, creds awsResolvedCreds, keyID string, now time.Time, data map[string]any) {
	raw, err := c.doReadOnlyQuery(ctx, creds, c.cfg.IAMBaseURL, "iam", url.Values{"Action": {"GetAccessKeyLastUsed"}, "AccessKeyId": {keyID}, "Version": {"2010-05-08"}})
	var used awsKeyLastUsedXML
	if err != nil || xml.Unmarshal(raw, &used) != nil {
		return
	}
	if used.Date == "" {
		data["never_used"] = true
		return
	}
	data["last_used_days"], data["last_used_at"], data["last_used_service"] = computeAgeDays(used.Date, now), used.Date, used.Service
}

func (c *AWSCollector) collectIAMMetadata(
	ctx context.Context,
	creds awsResolvedCreds,
	targetID, accountID string,
	now time.Time,
) ([]core.Fact, error) {
	// 1. Check OIDC providers and WebIdentity / SAML federated STS roles.
	var oidcProviders []string
	qOIDC := url.Values{"Action": {"ListOpenIDConnectProviders"}, "Version": {"2010-05-08"}}
	if rawOIDC, err := c.doReadOnlyQuery(ctx, creds, c.cfg.IAMBaseURL, "iam", qOIDC); err == nil {
		if strings.HasPrefix(strings.TrimSpace(string(rawOIDC)), "<") {
			var parsed awsListOIDCProvidersXML
			if xml.Unmarshal(rawOIDC, &parsed) == nil {
				for _, p := range parsed.Providers {
					if strings.TrimSpace(p.Arn) != "" {
						oidcProviders = append(oidcProviders, strings.TrimSpace(p.Arn))
					}
				}
			}
		} else {
			var parsed awsIAMJSONEnvelope
			if json.Unmarshal(rawOIDC, &parsed) == nil {
				for _, p := range parsed.OpenIDConnectProviderList {
					if strings.TrimSpace(p.Arn) != "" {
						oidcProviders = append(oidcProviders, strings.TrimSpace(p.Arn))
					}
				}
			}
		}
	}

	federatedRolesCount := 0
	qRoles := url.Values{"Action": {"ListRoles"}, "Version": {"2010-05-08"}}
	if rawRoles, err := c.doReadOnlyQuery(ctx, creds, c.cfg.IAMBaseURL, "iam", qRoles); err == nil {
		checkPolicy := func(doc string) bool {
			decoded, err := url.QueryUnescape(doc)
			if err != nil {
				decoded = doc
			}
			lower := strings.ToLower(decoded)
			return strings.Contains(lower, "assumerolewithwebidentity") ||
				strings.Contains(lower, "assumerolewithsaml") ||
				strings.Contains(lower, "federated")
		}
		if strings.HasPrefix(strings.TrimSpace(string(rawRoles)), "<") {
			var parsed awsListRolesXML
			if xml.Unmarshal(rawRoles, &parsed) == nil {
				for _, r := range parsed.Roles {
					if checkPolicy(r.AssumeRolePolicyDocument) {
						federatedRolesCount++
					}
				}
			}
		} else {
			var parsed awsIAMJSONEnvelope
			if json.Unmarshal(rawRoles, &parsed) == nil {
				for _, r := range parsed.Roles {
					if checkPolicy(r.AssumeRolePolicyDocument) {
						federatedRolesCount++
					}
				}
			}
		}
	}
	stsOIDCEnabled := len(oidcProviders) > 0 || federatedRolesCount > 0

	// 2. List IAM Users.
	qUsers := url.Values{"Action": {"ListUsers"}, "Version": {"2010-05-08"}}
	rawUsers, err := c.doReadOnlyQuery(ctx, creds, c.cfg.IAMBaseURL, "iam", qUsers)
	if err != nil {
		return nil, err
	}

	var users []awsIAMUserMeta
	if strings.HasPrefix(strings.TrimSpace(string(rawUsers)), "<") {
		var parsed awsListUsersXML
		if err := xml.Unmarshal(rawUsers, &parsed); err != nil {
			return nil, fmt.Errorf("cloud: parse aws ListUsers xml: %w", err)
		}
		for _, u := range parsed.Users {
			if strings.TrimSpace(u.UserName) == "" {
				continue
			}
			users = append(users, awsIAMUserMeta{
				username:      strings.TrimSpace(u.UserName),
				consoleAccess: strings.TrimSpace(u.PasswordLastUsed) != "",
			})
		}
	} else {
		var parsed awsIAMJSONEnvelope
		if err := json.Unmarshal(rawUsers, &parsed); err != nil {
			return nil, fmt.Errorf("cloud: parse aws ListUsers json: %w", err)
		}
		for _, u := range parsed.Users {
			if strings.TrimSpace(u.UserName) == "" {
				continue
			}
			meta := awsIAMUserMeta{
				username:      strings.TrimSpace(u.UserName),
				email:         strings.TrimSpace(u.Email),
				consoleAccess: strings.TrimSpace(u.PasswordLastUsed) != "",
			}
			if u.ConsoleAccess != nil {
				meta.consoleAccess = *u.ConsoleAccess
			}
			users = append(users, meta)
		}
	}

	var facts []core.Fact
	activeLongLivedKeys := 0

	// 3. Per-user MFA devices & AccessKeyMetadata (ONLY key ID, status, age; NEVER secret key).
	admins, adminsKnown := c.administrators(ctx, creds)
	for i := range users {
		u := &users[i]

		// What AWS does not say stays out, so that no rule takes it for a no.
		rights := map[string]any{}
		if adminsKnown {
			rights["privileged"] = admins[u.username]
		}
		data := map[string]any{
			"provider":       "aws",
			"account_id":     accountID,
			"username":       u.username,
			"email":          u.email,
			"active":         true,
			"console_access": c.hasPassword(ctx, creds, *u),
		}
		maps.Copy(data, rights)
		if has, known := c.hasSecondFactor(ctx, creds, u.username); known {
			data["mfa_enabled"] = has
		}
		facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudIAMUser, fmt.Sprintf("aws:%s:%s", accountID, u.username), data))

		qKeys := url.Values{"Action": {"ListAccessKeys"}, "UserName": {u.username}, "Version": {"2010-05-08"}}
		rawKeys, err := c.doReadOnlyQuery(ctx, creds, c.cfg.IAMBaseURL, "iam", qKeys)
		if err != nil {
			continue
		}

		type rawKeyMeta struct {
			keyID        string
			status       string
			createDate   string
			lastUsedDate string
			ageOverride  *int
		}
		var keyList []rawKeyMeta
		if strings.HasPrefix(strings.TrimSpace(string(rawKeys)), "<") {
			var parsed awsListAccessKeysXML
			if xml.Unmarshal(rawKeys, &parsed) == nil {
				for _, k := range parsed.Keys {
					keyList = append(keyList, rawKeyMeta{
						keyID:      k.AccessKeyID,
						status:     k.Status,
						createDate: k.CreateDate,
					})
				}
			}
		} else {
			var parsed awsIAMJSONEnvelope
			if json.Unmarshal(rawKeys, &parsed) == nil {
				for _, k := range parsed.AccessKeyMetadata {
					if k.UserName != "" && !strings.EqualFold(k.UserName, u.username) {
						continue
					}
					keyList = append(keyList, rawKeyMeta{
						keyID:        k.AccessKeyID,
						status:       k.Status,
						createDate:   k.CreateDate,
						lastUsedDate: k.LastUsedDate,
						ageOverride:  k.AgeDays,
					})
				}
			}
		}

		for _, km := range keyList {
			if strings.TrimSpace(km.keyID) == "" {
				continue
			}
			active := strings.EqualFold(strings.TrimSpace(km.status), "Active")
			if active {
				activeLongLivedKeys++
			}
			ageDays := computeAgeDays(km.createDate, now)
			if km.ageOverride != nil {
				ageDays = *km.ageOverride
			}
			lastUsedDays := -1
			if strings.TrimSpace(km.lastUsedDate) != "" {
				lastUsedDays = computeAgeDays(km.lastUsedDate, now)
			}

			maskedID := MaskAccessKeyID(km.keyID)
			fp := KeyIDFingerprint(km.keyID)
			factKey := fmt.Sprintf("aws:%s:%s:%s", accountID, u.username, fp[:16])

			data := map[string]any{
				"provider":         "aws",
				"account_id":       accountID,
				"username":         u.username,
				"email":            u.email,
				"key_id":           maskedID,
				"key_fingerprint":  fp,
				"active":           active,
				"created_at":       strings.TrimSpace(km.createDate),
				"age_days":         ageDays,
				"last_used_days":   lastUsedDays,
				"sts_oidc_enabled": stsOIDCEnabled,
			}
			maps.Copy(data, rights)
			if active {
				c.keyUse(ctx, creds, km.keyID, now, data)
			}
			if km.keyID == creds.accessKeyID {
				data["vault_names"] = []string{c.cfg.AccessKeyIDVaultRef, c.cfg.SecretKeyVaultRef}
			}
			facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudIAMAccessKey, factKey, data))
		}
	}

	facts = append(facts, core.NewFact(c.ID(), targetID, FactKindCloudIAMFederation, "aws:"+accountID, map[string]any{
		"provider":              "aws",
		"account_id":            accountID,
		"sts_oidc_enabled":      stsOIDCEnabled,
		"oidc_providers":        oidcProviders,
		"federated_roles_count": federatedRolesCount,
		"long_lived_keys_count": activeLongLivedKeys,
	}))

	return facts, nil
}

func computeAgeDays(ts string, now time.Time) int {
	trimmed := strings.TrimSpace(ts)
	if trimmed == "" {
		return 0
	}
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02T15:04:05Z", "2006-01-02"} {
		if parsed, err := time.Parse(layout, trimmed); err == nil {
			if now.Before(parsed) {
				return 0
			}
			return int(now.Sub(parsed).Hours() / 24)
		}
	}
	return 0
}

// IsWorldOpenCIDR reports whether cidr opens traffic to the entire public internet (0.0.0.0/0 or ::/0).
func IsWorldOpenCIDR(cidr string) bool {
	c := strings.ToLower(strings.TrimSpace(cidr))
	return c == "0.0.0.0/0" || c == "::/0" || c == "0:0:0:0:0:0:0:0/0" || c == "any" || c == "*"
}

func parsePortRangeString(portSpec string) (int, int) {
	trimmed := strings.ToLower(strings.TrimSpace(portSpec))
	if trimmed == "" || trimmed == "all" || trimmed == "any" || trimmed == "0" || trimmed == "1-65535" || trimmed == "0-65535" {
		return 0, 65535
	}
	if strings.Contains(trimmed, "-") {
		parts := strings.SplitN(trimmed, "-", 2)
		from, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		to, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 == nil && err2 == nil {
			if to < from {
				to = from
			}
			return from, to
		}
	}
	if p, err := strconv.Atoi(trimmed); err == nil && p > 0 {
		return p, p
	}
	return 0, 65535
}

func mergeUniqueStrings(base, extra []string) []string {
	seen := make(map[string]bool, len(base)+len(extra))
	var out []string
	for _, s := range base {
		t := strings.TrimSpace(s)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	for _, s := range extra {
		t := strings.TrimSpace(s)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}
