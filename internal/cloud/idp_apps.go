package cloud

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	// CollectorIDEntraApps is the plugin ID of the opt-in read-only Entra ID application collector.
	CollectorIDEntraApps = "idp.entra_id_apps"
	// SourceKindIdPApps is the core.SourceFailure kind of the application list. Like SourceKindIdPSignIns it is a
	// source of its own, so that a missing permission does not hold back the user inventory.
	SourceKindIdPApps = "idp_apps"
	// FactKindIdPApp is the fact of one application that has permissions or keys; its data is an AppAccess.
	FactKindIdPApp = "idp.app"

	permissionEntraApps = "Application.Read.All"
	maxAppPermissions   = 100
)

var graphIDPattern = regexp.MustCompile(`^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$`)

// highImpactPermissions are the application permissions to look at first when a key was stolen, by how far they reach.
// https://learn.microsoft.com/en-us/graph/permissions-reference has those of Microsoft Graph, and
// https://learn.microsoft.com/en-us/exchange/client-developer/exchange-web-services/how-to-authenticate-an-ews-application-by-using-oauth
// has full_access_as_app.
var highImpactPermissions = map[string]int{
	// Can give itself or others every other permission, or take over accounts.
	"AppRoleAssignment.ReadWrite.All": 3, "Application.ReadWrite.All": 3, "Directory.ReadWrite.All": 3, "Domain.ReadWrite.All": 3,
	"RoleManagement.ReadWrite.Directory": 3, "UserAuthenticationMethod.ReadWrite.All": 3,
	// Reads, changes or sends the mail, files and chats of everybody, or changes accounts and groups.
	"Mail.Read": 2, "Mail.ReadWrite": 2, "Mail.Send": 2, "full_access_as_app": 2, "Chat.Read.All": 2,
	"Files.Read.All": 2, "Files.ReadWrite.All": 2, "Sites.Read.All": 2, "Sites.ReadWrite.All": 2, "Sites.FullControl.All": 2,
	"User.ReadWrite.All": 2, "Group.ReadWrite.All": 2, "GroupMember.ReadWrite.All": 2,
	"Application.ReadWrite.OwnedBy": 2, "Policy.ReadWrite.ConditionalAccess": 2,
	// Reads who works here.
	"Directory.Read.All": 1, "User.Read.All": 1,
}

// permissionResources are the services of Microsoft whose application permissions are read. The IDs are the same in every
// tenant: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-service-principal-table,
// https://learn.microsoft.com/en-us/graph/migrate-azure-ad-graph-configure-permissions and, for Exchange, the page above.
var permissionResources = map[string]string{
	"00000003-0000-0000-c000-000000000000": "", // Microsoft Graph
	"00000002-0000-0ff1-ce00-000000000000": "Exchange Online",
	"00000003-0000-0ff1-ce00-000000000000": "SharePoint Online",
	"00000002-0000-0000-c000-000000000000": "Azure AD Graph",
}

// AppAccess is an application that can sign in to a tenant by itself: who runs it, what it may do there, the keys it has,
// and when it signed in last.
type AppAccess struct {
	Provider    string `json:"provider"`
	TenantID    string `json:"tenant_id"`
	AppID       string `json:"app_id"`
	PrincipalID string `json:"service_principal_id,omitempty"`
	Name        string `json:"name"`
	TurnedOff   bool   `json:"turned_off,omitempty"`
	// External is set for an application of another company. Its keys are in the tenant of that company, except those
	// that somebody added here.
	External       bool   `json:"external"`
	Vendor         string `json:"vendor,omitempty"`
	VendorVerified bool   `json:"vendor_verified,omitempty"` // by Microsoft
	// Read is false when the permissions and keys were not read, and the application is only known from its sign-ins.
	Read         bool       `json:"permissions_read"`
	Permissions  []string   `json:"permissions,omitempty"`
	HighImpact   []string   `json:"high_impact_permissions,omitempty"`
	Keys         []AppKey   `json:"keys,omitempty"`
	LastSignInAt *time.Time `json:"last_sign_in_at,omitempty"`
	Networks     []string   `json:"networks,omitempty"` // of the last sign-ins with a key, latest first
}

// AppKey is a client secret or certificate of an application, without its value.
type AppKey struct {
	ID      string     `json:"id"`
	Type    string     `json:"type"`
	Created *time.Time `json:"created_at,omitempty"`
	Expires *time.Time `json:"expires_at,omitempty"`
}

// AppInventory lists the applications in facts, stored or fresh, in the order in which to replace their keys after a
// theft: the widest permissions first, then the ones in use. Applications that are turned off come last.
func AppInventory(facts []core.Fact) []AppAccess {
	apps, read := make(map[string]*AppAccess), make(map[string]bool)
	for _, f := range facts {
		if f.Kind == FactKindIdPApp {
			a := decode[AppAccess](f.Data)
			apps[a.TenantID+"|"+a.AppID], read[a.TenantID] = &a, true
		}
	}
	for _, f := range facts {
		if f.Kind != FactKindAppNetworks {
			continue
		}
		r := decode[appNetworks](f.Data)
		a := apps[r.TenantID+"|"+r.AppID]
		if a == nil {
			a = &AppAccess{Provider: r.Provider, TenantID: r.TenantID, AppID: r.AppID, PrincipalID: r.PrincipalID, Name: r.Name, External: r.External, Read: read[r.TenantID]}
			apps[r.TenantID+"|"+r.AppID] = a
		}
		a.LastSignInAt = &r.Last
		for _, n := range r.Networks {
			a.Networks = append(a.Networks, n.Network)
		}
	}
	reach := func(a AppAccess) (most int) {
		for _, p := range a.HighImpact {
			most = max(most, highImpactPermissions[permissionName(p)])
		}
		return most
	}
	used := func(a AppAccess) (at time.Time) {
		if a.LastSignInAt != nil {
			at = *a.LastSignInAt
		}
		return at
	}
	off := func(a AppAccess) int {
		if a.TurnedOff {
			return 1
		}
		return 0
	}
	out := make([]AppAccess, 0, len(apps))
	for _, a := range apps {
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b AppAccess) int {
		return cmp.Or(off(a)-off(b), reach(b)-reach(a), used(b).Compare(used(a)), strings.Compare(a.Name, b.Name), strings.Compare(a.TenantID+a.AppID, b.TenantID+b.AppID))
	})
	return out
}

// permissionName cuts the service from "Mail.Read (Exchange Online)".
func permissionName(p string) string {
	name, _, _ := strings.Cut(p, " (")
	return name
}

// EntraAppCollectorConfig configures the read-only collector of the applications of one Entra ID tenant.
type EntraAppCollectorConfig struct {
	TenantID      string
	BaseURL       string // default https://graph.microsoft.com/v1.0
	Vault         *security.Vault
	TokenVaultRef string
	HTTPClient    *http.Client
	Now           func() time.Time
}

// EntraAppCollector reads the applications of a tenant with their application permissions and the IDs and dates of their
// keys.
type EntraAppCollector struct {
	cfg EntraAppCollectorConfig
}

// NewEntraAppCollector constructs an EntraAppCollector.
func NewEntraAppCollector(cfg EntraAppCollectorConfig) *EntraAppCollector {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://graph.microsoft.com/v1.0"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &EntraAppCollector{cfg: cfg}
}

func (c *EntraAppCollector) ID() string { return CollectorIDEntraApps }

// graphKeys are the keys of an application or service principal. Graph also sends the first characters of a secret
// (hint) and the public part of a certificate (key). They have no field here, so nothing can store them.
// https://learn.microsoft.com/en-us/graph/api/resources/passwordcredential?view=graph-rest-1.0
// https://learn.microsoft.com/en-us/graph/api/resources/keycredential?view=graph-rest-1.0
type graphKeys struct {
	Secrets      []graphKey `json:"passwordCredentials"`
	Certificates []graphKey `json:"keyCredentials"`
}

type graphKey struct {
	KeyID string     `json:"keyId"`
	Group string     `json:"customKeyIdentifier"` // compared, not stored
	Usage string     `json:"usage"`
	Start *time.Time `json:"startDateTime"`
	End   *time.Time `json:"endDateTime"`
}

// signInKeys returns the keys that an application can sign in with. The certificate with which Entra ID signs SAML tokens
// for an application is stored there as three keys that share an identifier, one with usage Sign. Nobody signs in with
// those: https://learn.microsoft.com/en-us/graph/api/serviceprincipal-addtokensigningcertificate?view=graph-rest-1.0
func (k graphKeys) signInKeys() []AppKey {
	signing := make(map[string]bool)
	for _, c := range k.Certificates {
		if strings.EqualFold(c.Usage, "Sign") {
			signing[c.KeyID], signing[c.Group] = true, true
		}
	}
	delete(signing, "")
	var out []AppKey
	add := func(keys []graphKey, kind string) {
		for _, key := range keys {
			if id := safeID(key.KeyID); id != "" && !signing[key.KeyID] && !signing[key.Group] {
				out = append(out, AppKey{ID: id, Type: kind, Created: key.Start, Expires: key.End})
			}
		}
	}
	add(k.Secrets, keyTypeSecret)
	add(k.Certificates, keyTypeCertificate)
	return out
}

type entraServicePrincipal struct {
	ID                string `json:"id"`
	AppID             string `json:"appId"`
	DisplayName       string `json:"displayName"`
	AccountEnabled    *bool  `json:"accountEnabled"`
	OwnerTenantID     string `json:"appOwnerOrganizationId"`
	Type              string `json:"servicePrincipalType"`
	PublisherName     string `json:"publisherName"`
	VerifiedPublisher struct {
		DisplayName string `json:"displayName"`
	} `json:"verifiedPublisher"`
	graphKeys
}

type entraApplication struct {
	AppID string `json:"appId"`
	graphKeys
}

type entraAppRoles struct {
	AppRoles []struct {
		ID    string `json:"id"`
		Value string `json:"value"`
	} `json:"appRoles"`
}

type entraAppRoleAssignment struct {
	AppRoleID   string `json:"appRoleId"`
	PrincipalID string `json:"principalId"`
}

// Collect reads all service principals, the app registrations of the tenant, which hold the keys of its own
// applications, and for each service of permissionResources who has which of its application permissions. Every request
// needs Application.Read.All:
// https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0 (at most 100 per page)
// https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0
// https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignedto?view=graph-rest-1.0
//
// Left out are applications of Microsoft and managed identities, whose keys nobody holds, and applications without
// application permissions and keys: these act for a signed-in user only.
func (c *EntraAppCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	token, err := resolveVaultCredential(c.cfg.Vault, c.cfg.TokenVaultRef)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(strings.TrimSpace(c.cfg.BaseURL), "/")
	tenant := cleanLogText(c.cfg.TenantID, 128)
	targetID := firstNonEmpty(strings.TrimSpace(target.ID), "idp:entra_id:apps")

	ctx, cancel := context.WithTimeout(ctx, maxIdPInventoryTime)
	defer cancel()
	s := idpSession(c.cfg.HTTPClient, "entra_id", "Bearer "+token)
	principals, err := graphAll[entraServicePrincipal](ctx, s, base+"/servicePrincipals?$top=100&$select=id,appId,displayName,accountEnabled,appOwnerOrganizationId,"+
		"servicePrincipalType,publisherName,verifiedPublisher,passwordCredentials,keyCredentials", permissionEntraApps)
	if err != nil {
		return nil, fmt.Errorf("cloud: entra_id service principals: %w", err)
	}
	registered, err := graphAll[entraApplication](ctx, s, base+"/applications?$top=999&$select=id,appId,passwordCredentials,keyCredentials", permissionEntraApps)
	if err != nil {
		return nil, fmt.Errorf("cloud: entra_id applications: %w", err)
	}
	own := make(map[string]graphKeys)
	for _, a := range registered {
		own[identityKey(a.AppID)] = a.graphKeys
	}

	permissions := make(map[string][]string)
	for _, sp := range principals {
		service, ok := permissionResources[identityKey(sp.AppID)]
		if !ok || !graphIDPattern.MatchString(sp.ID) {
			continue
		}
		if err := readAppPermissions(ctx, s, base+"/servicePrincipals/"+url.PathEscape(sp.ID), service, permissions); err != nil {
			return nil, fmt.Errorf("cloud: entra_id application permissions: %w", err)
		}
	}

	now := c.cfg.Now().UTC().Truncate(time.Second)
	var facts []core.Fact
	for _, sp := range principals {
		appID, owner := identityKey(sp.AppID), identityKey(sp.OwnerTenantID)
		if safeID(appID) == "" || microsoftTenants[owner] || strings.EqualFold(sp.Type, "ManagedIdentity") || strings.EqualFold(sp.Type, "SocialIdp") {
			continue
		}
		keys, registeredHere := own[appID]
		a := AppAccess{
			Provider: "entra_id", TenantID: tenant, AppID: appID, PrincipalID: safeID(identityKey(sp.ID)), Name: orUnknown(cleanLogText(firstNonEmpty(sp.DisplayName, sp.AppID), 128)),
			TurnedOff: sp.AccountEnabled != nil && !*sp.AccountEnabled, Read: true,
			External:    owner != "" && owner != identityKey(tenant) && !registeredHere,
			Permissions: permissions[identityKey(sp.ID)], Keys: append(keys.signInKeys(), sp.signInKeys()...),
		}
		if len(a.Permissions) == 0 && len(a.Keys) == 0 {
			continue
		}
		if a.External {
			a.Vendor = cleanLogText(firstNonEmpty(sp.VerifiedPublisher.DisplayName, sp.PublisherName), 128)
			a.VendorVerified = sp.VerifiedPublisher.DisplayName != ""
		}
		slices.SortFunc(a.Permissions, func(x, y string) int {
			return cmp.Or(highImpactPermissions[permissionName(y)]-highImpactPermissions[permissionName(x)], strings.Compare(x, y))
		})
		a.Permissions = slices.Compact(a.Permissions)
		a.Permissions = a.Permissions[:min(len(a.Permissions), maxAppPermissions)]
		for _, p := range a.Permissions {
			if highImpactPermissions[permissionName(p)] > 0 {
				a.HighImpact = append(a.HighImpact, p)
			}
		}
		f := core.NewFact(c.ID(), targetID, FactKindIdPApp, a.AppID, decode[map[string]any](a))
		f.CollectedAt = now
		facts = append(facts, f)
	}
	return facts, nil
}

// readAppPermissions adds the application permissions that a service gave out, by the ID of the service principal.
func readAppPermissions(ctx context.Context, s *signInSession, service, name string, permissions map[string][]string) error {
	names := make(map[string]string)
	err := s.each(ctx, service+"?$select=id,appId,appRoles", permissionEntraApps, func(body []byte, _ http.Header) (string, error) {
		var sp entraAppRoles
		if err := json.Unmarshal(body, &sp); err != nil {
			return "", errors.New("malformed JSON in response")
		}
		for _, r := range sp.AppRoles {
			if value := cleanLogText(r.Value, 100); value != "" {
				if name != "" {
					value += " (" + name + ")"
				}
				names[identityKey(r.ID)] = value
			}
		}
		return "", nil
	})
	if err != nil {
		return err
	}
	given, err := graphAll[entraAppRoleAssignment](ctx, s, service+"/appRoleAssignedTo", permissionEntraApps)
	if err != nil {
		return err
	}
	for _, g := range given {
		id, who := identityKey(g.AppRoleID), identityKey(g.PrincipalID)
		if value := cmp.Or(names[id], safeID(id)); value != "" && id != zeroGUID { // access without a permission
			permissions[who] = append(permissions[who], value)
		}
	}
	return nil
}
