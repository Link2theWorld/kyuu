package core

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func validADDomain() ADDomainConfig {
	return ADDomainConfig{
		ID:               "corp",
		LDAPURL:          "ldaps://dc01.example.com",
		BaseDN:           "DC=example,DC=com",
		BindDN:           "svc_kyuu@example.com",
		PasswordVaultRef: "ad_corp_bind",
	}
}

func TestADConfigValidateAccepts(t *testing.T) {
	cases := map[string]func(*ADDomainConfig){
		"ldaps":           func(*ADDomainConfig) {},
		"ldaps port":      func(d *ADDomainConfig) { d.LDAPURL = "ldaps://192.0.2.10:3269" },
		"starttls":        func(d *ADDomainConfig) { d.LDAPURL, d.StartTLS = "ldap://dc01.example.com", true },
		"plaintext":       func(d *ADDomainConfig) { d.LDAPURL, d.AllowPlaintext = "ldap://198.51.100.7", true },
		"dn bind":         func(d *ADDomainConfig) { d.BindDN = "CN=svc_kyuu,OU=Service,DC=example,DC=com" },
		"ou base":         func(d *ADDomainConfig) { d.BaseDN = "OU=Corp,DC=example,DC=com" },
		"tuned":           func(d *ADDomainConfig) { d.Timeout, d.PageSize, d.CACertPath = "45s", 200, "/etc/kyuu/ad-ca.pem" },
		"trailing slash":  func(d *ADDomainConfig) { d.LDAPURL = "ldaps://dc01.example.com/" },
		"upper scheme":    func(d *ADDomainConfig) { d.LDAPURL = "LDAPS://dc01.example.com" },
		"netbios binddn":  func(d *ADDomainConfig) { d.BindDN = `EXAMPLE\svc_kyuu` },
		"max page size":   func(d *ADDomainConfig) { d.PageSize = MaxADPageSize },
		"timeout minimum": func(d *ADDomainConfig) { d.Timeout = "1s" },
	}
	for name, mod := range cases {
		d := validADDomain()
		mod(&d)
		if err := (ADConfig{Domains: []ADDomainConfig{d}}).Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := (ADConfig{}).Validate(); err != nil {
		t.Errorf("empty config: %v", err)
	}
}

func TestADConfigValidateRejects(t *testing.T) {
	cases := map[string]struct {
		mod  func(*ADDomainConfig)
		want string
	}{
		"no id":              {func(d *ADDomainConfig) { d.ID = " " }, "id is required"},
		"bad id":             {func(d *ADDomainConfig) { d.ID = "corp lab" }, "id"},
		"dash id":            {func(d *ADDomainConfig) { d.ID = "-corp" }, "id"},
		"long id":            {func(d *ADDomainConfig) { d.ID = strings.Repeat("a", 65) }, "id"},
		"no url":             {func(d *ADDomainConfig) { d.LDAPURL = "" }, "ldap_url is required"},
		"http":               {func(d *ADDomainConfig) { d.LDAPURL = "https://dc01.example.com" }, "scheme"},
		"no host":            {func(d *ADDomainConfig) { d.LDAPURL = "ldaps://" }, "ldap_url"},
		"credentials":        {func(d *ADDomainConfig) { d.LDAPURL = "ldaps://svc:hunter2@dc01.example.com" }, "credentials"},
		"path":               {func(d *ADDomainConfig) { d.LDAPURL = "ldaps://dc01.example.com/DC=example" }, "path"},
		"query":              {func(d *ADDomainConfig) { d.LDAPURL = "ldaps://dc01.example.com?x=1" }, "path"},
		"fragment":           {func(d *ADDomainConfig) { d.LDAPURL = "ldaps://dc01.example.com#x" }, "path"},
		"ldaps with tls":     {func(d *ADDomainConfig) { d.StartTLS = true }, "start_tls"},
		"plain ldap":         {func(d *ADDomainConfig) { d.LDAPURL = "ldap://dc01.example.com" }, "start_tls"},
		"no base":            {func(d *ADDomainConfig) { d.BaseDN = "" }, "base_dn is required"},
		"base without dc":    {func(d *ADDomainConfig) { d.BaseDN = "OU=Corp" }, "DC="},
		"base control":       {func(d *ADDomainConfig) { d.BaseDN = "DC=example\n,DC=com" }, "base_dn"},
		"base bidi":          {func(d *ADDomainConfig) { d.BaseDN = "DC=example\u202e,DC=com" }, "base_dn"},
		"base too long":      {func(d *ADDomainConfig) { d.BaseDN = "DC=" + strings.Repeat("a", 1100) }, "base_dn"},
		"no bind":            {func(d *ADDomainConfig) { d.BindDN = "" }, "bind_dn is required"},
		"bind control":       {func(d *ADDomainConfig) { d.BindDN = "svc\x00@example.com" }, "bind_dn"},
		"bind too long":      {func(d *ADDomainConfig) { d.BindDN = strings.Repeat("b", 513) }, "bind_dn"},
		"no vault ref":       {func(d *ADDomainConfig) { d.PasswordVaultRef = "" }, "password_vault_ref"},
		"inline password":    {func(d *ADDomainConfig) { d.PasswordVaultRef = "password=CorrectHorseBattery" }, "vault key name"},
		"ca control":         {func(d *ADDomainConfig) { d.CACertPath = "/etc/ca\n.pem" }, "ca_cert_path"},
		"bad timeout":        {func(d *ADDomainConfig) { d.Timeout = "soon" }, "timeout"},
		"short timeout":      {func(d *ADDomainConfig) { d.Timeout = "500ms" }, "timeout"},
		"long timeout":       {func(d *ADDomainConfig) { d.Timeout = "1h" }, "timeout"},
		"negative page size": {func(d *ADDomainConfig) { d.PageSize = -1 }, "page_size"},
		"huge page size":     {func(d *ADDomainConfig) { d.PageSize = MaxADPageSize + 1 }, "page_size"},
	}
	for name, tc := range cases {
		d := validADDomain()
		tc.mod(&d)
		err := (ADConfig{Domains: []ADDomainConfig{d}}).Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "ad.domains[0]") {
			t.Errorf("%s: err = %v, want mention of %q", name, err, tc.want)
		}
	}

	dup := validADDomain()
	dup.ID = "CORP"
	if err := (ADConfig{Domains: []ADDomainConfig{validADDomain(), dup}}).Validate(); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate ids: %v", err)
	}
}

func TestADConfigDefaultsAndHelpers(t *testing.T) {
	d := validADDomain()
	if d.EffectiveTimeout() != DefaultADTimeout || d.EffectivePageSize() != DefaultADPageSize {
		t.Error("defaults")
	}
	d.Timeout, d.PageSize = "2m", 100
	if d.EffectiveTimeout() != 2*time.Minute || d.EffectivePageSize() != 100 {
		t.Error("overrides")
	}
	d.Timeout, d.PageSize = "1h", 5000
	if d.EffectiveTimeout() != DefaultADTimeout || d.EffectivePageSize() != DefaultADPageSize {
		t.Error("out-of-range values fall back to defaults")
	}
	modes := map[string]ADDomainConfig{
		"ldaps":     {LDAPURL: "ldaps://dc01.example.com"},
		"starttls":  {LDAPURL: "ldap://dc01.example.com", StartTLS: true},
		"plaintext": {LDAPURL: "ldap://dc01.example.com", AllowPlaintext: true},
	}
	for want, cfg := range modes {
		if got := cfg.TLSMode(); got != want {
			t.Errorf("TLSMode(%s) = %s", cfg.LDAPURL, got)
		}
	}
	c := ADConfig{Domains: []ADDomainConfig{validADDomain()}}
	if !c.Enabled() || !c.HasVaultRefs() || (ADConfig{}).Enabled() || (ADConfig{}).HasVaultRefs() {
		t.Error("Enabled/HasVaultRefs")
	}
	if got, ok := c.Domain(" corp "); !ok || got.TargetID() != "ad:corp" {
		t.Errorf("Domain lookup = %+v %v", got, ok)
	}
	if _, ok := c.Domain("lab"); ok {
		t.Error("unknown domain found")
	}
}

func TestConfigValidatesADSectionAndRoundTrips(t *testing.T) {
	cfg := DefaultConfig()
	bad := validADDomain()
	bad.LDAPURL = "ldap://dc01.example.com"
	cfg.AD.Domains = []ADDomainConfig{bad}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "ad.domains[0]") {
		t.Fatalf("Config.Validate should check the ad section: %v", err)
	}

	good := validADDomain()
	good.LDAPURL, good.StartTLS, good.Timeout, good.PageSize = "ldap://dc01.example.com", true, "45s", 250
	cfg.AD.Domains = []ADDomainConfig{good}
	path := filepath.Join(t.TempDir(), "kyuu.yaml")
	if err := SaveConfig(path, &cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded.AD, cfg.AD) {
		t.Fatalf("round trip: %+v", loaded.AD)
	}

	plain := DefaultConfig()
	if err := SaveConfig(path, &plain); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadConfig(path)
	if err != nil || loaded.AD.Enabled() {
		t.Fatalf("default config must not enable AD: %+v %v", loaded, err)
	}
}
