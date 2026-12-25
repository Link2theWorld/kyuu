package cloud

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"net/url"
	"slices"
	"strings"
)

// awsPrincipalXML is a user or a group in the answer to GetAccountAuthorizationDetails, with its policies.
type awsPrincipalXML struct {
	User     string   `xml:"UserName"`
	Group    string   `xml:"GroupName"`
	In       []string `xml:"GroupList>member"`
	Attached []string `xml:"AttachedManagedPolicies>member>PolicyArn"`
	OfUser   []string `xml:"UserPolicyList>member>PolicyDocument"`
	OfGroup  []string `xml:"GroupPolicyList>member>PolicyDocument"`
}

// administrators returns the users of an account who can do everything in it, or give themselves the right to. ok is
// false when AWS does not say who they are.
func (c *AWSCollector) administrators(ctx context.Context, creds awsResolvedCreds) (admins map[string]bool, ok bool) {
	var principals []awsPrincipalXML
	query := url.Values{"Action": {"GetAccountAuthorizationDetails"}, "Filter.member.1": {"User"}, "Filter.member.2": {"Group"}, "Version": {"2010-05-08"}}
	for more := true; more; {
		raw, err := c.doReadOnlyQuery(ctx, creds, c.cfg.IAMBaseURL, "iam", query)
		var page struct {
			Users     []awsPrincipalXML `xml:"GetAccountAuthorizationDetailsResult>UserDetailList>member"`
			Groups    []awsPrincipalXML `xml:"GetAccountAuthorizationDetailsResult>GroupDetailList>member"`
			Truncated bool              `xml:"GetAccountAuthorizationDetailsResult>IsTruncated"`
			Marker    string            `xml:"GetAccountAuthorizationDetailsResult>Marker"`
		}
		if err != nil || xml.Unmarshal(raw, &page) != nil || len(page.Users) == 0 && len(principals) == 0 {
			return nil, false
		}
		principals = append(append(principals, page.Groups...), page.Users...)
		more = page.Truncated && page.Marker != query.Get("Marker")
		query.Set("Marker", page.Marker)
	}
	admins = map[string]bool{}
	groups := map[string]bool{}
	for _, p := range principals {
		if p.Group != "" && allowsEverything(p.Attached, p.OfGroup) {
			groups[p.Group] = true
		}
	}
	for _, p := range principals {
		if p.User != "" && (allowsEverything(p.Attached, p.OfUser) || slices.ContainsFunc(p.In, func(g string) bool { return groups[g] })) {
			admins[p.User] = true
		}
	}
	return admins, true
}

// allowsEverything reports whether policies let somebody do everything in an account, or change the rights of its users,
// which comes to the same. PowerUserAccess leaves out nothing but the users. documents are policies as the API writes
// them, encoded for a URL.
func allowsEverything(attached, documents []string) bool {
	for _, arn := range attached {
		switch arn {
		case "arn:aws:iam::aws:policy/AdministratorAccess", "arn:aws:iam::aws:policy/IAMFullAccess", "arn:aws:iam::aws:policy/PowerUserAccess":
			return true
		}
	}
	for _, document := range documents {
		text, err := url.QueryUnescape(document)
		var policy struct{ Statement oneOrMore[policyStatement] }
		if err != nil || json.Unmarshal([]byte(text), &policy) != nil {
			continue
		}
		for _, s := range policy.Statement {
			if s.Effect == "Allow" && slices.Contains(s.Resource, "*") && (slices.Contains(s.Action, "*") || slices.ContainsFunc(s.Action, func(a string) bool { return strings.EqualFold(a, "iam:*") })) {
				return true
			}
		}
	}
	return false
}

type policyStatement struct {
	Effect           string
	Action, Resource oneOrMore[string]
}

// oneOrMore reads a value of a policy, which is a list or, when there is only one, the thing itself.
type oneOrMore[T any] []T

func (l *oneOrMore[T]) UnmarshalJSON(raw []byte) error {
	if len(raw) > 0 && raw[0] == '[' {
		return json.Unmarshal(raw, (*[]T)(l))
	}
	var one T
	if err := json.Unmarshal(raw, &one); err != nil {
		return err
	}
	*l = oneOrMore[T]{one}
	return nil
}
