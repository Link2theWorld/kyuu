package secrets

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

// fillIn matches what a file has in place of a secret: a marker that a program fills in, a reference to the place that
// has the secret, a hash of it, or the type of a field.
var fillIn = regexp.MustCompile(`(?i)^(?:` + strings.Join([]string{
	// %DB_PASSWORD%, %(DB_PASSWORD)s, @DB_PASSWORD@, __DB_PASSWORD__, {db_password}, #{DB_PASSWORD}#, [hidden], (redacted)
	`%[a-z_]+%`, `%\([a-z_]+\)s`, `@@?[a-z_]+@@?`, `__[a-z_]+__`, `#?\{[a-z_.]+\}#?`, `\[[a-z _-]+\]`, `\([a-z _-]+\)`,
	`redacted|hidden|masked|omitted|undefined|unset|to[-_ ]?do|to[-_ ]be[-_ ](?:set|defined|replaced|changed).*`,
	`(?:please[-_ ])?(?:replace|insert|enter|fill|put)[-_ ]?(?:me|this|with|your|in|here)(?:[-_ ].*)?`,
	// sk-your-key, sk-..., sk-no-key-required, not-needed
	`[a-z]{2,4}(?:[-_][a-z]+)?[-_]your[-_ ].*`, `.*(?:\.{3}|…)`, `[a-z_-]*(?:\.{3,}|…)[a-z0-9]{1,8}`,
	`(?:sk-)?(?:no|not|none|fake|dummy|unused|placeholder)(?:[-_ ](?:api|key|token|needed|required|used|necessary))+`,
	`bearer|basic`,
	// Tags of Ansible, Home Assistant and CloudFormation, SOPS, password managers, clouds, and settings of programs.
	`!(?:vault|secret|include|file|reference|env(?:_var)?|ref|sub|getatt|importvalue|join|select|if|findinmap|base64)\b.*`,
	`enc\[.*\]`, `\{cipher\}.*`, `(?:vault|ssm|secretsmanager|aws-?sm|gcp-?sm|sm|env|keyring|awskms|gcpkms):[a-z_/][\w./#:+-]*`, `(?:op|vault|bws|pass|doppler)://.*`, `arn:aws[a-z-]*:.*`,
	`(?:process\.env|import\.meta\.env|env|secrets)\.[a-z_]\w*`, `(?:secretkey|field|configmapkey|resourcefield)ref|valuefrom`,
	// Hashes.
	`\{(?:bcrypt|pbkdf2|scrypt|argon2|ssha|sha|sha256|sha512|crypt|md5|smd5)[\w@.-]*\}\S+`, `(?:pbkdf2|scrypt|argon2|bcrypt|sha1|sha256|sha512|md5|scram)[\w:.-]*\$.+`,
	// Types and rules of fields, and versions of packages.
	`(?:string|required|optional|nullable|boolean|integer|number|varchar|text)[!?;,]?`, `(?:required|nullable|sometimes|string|bail|confirmed)(?:\|[^|\s]+)+`,
	`[~^<>=!]+\s*v?[0-9]+(?:\.[0-9x*]+)+(?:[-+., <>=~^|].*)?`, `v?[0-9]+\.[0-9]+\.[0-9x*]+(?:[-+.][\w.-]+)?`, `(?:workspace|npm|link|catalog):.*`,
}, "|") + `)$`)

var (
	// fieldType matches { type: string } and { version = "1.0" }, fieldValue a default next to it.
	fieldType  = regexp.MustCompile(`(?i)^\{.*\b(?:type|\$?ref|version|workspace|env|valuefrom|secretkeyref)["']?\s*[:=].*\}[,;]?$`)
	fieldValue = regexp.MustCompile(`(?i)\b(?:default|value|const|enum)["']?\s*[:=(]`)
	// place matches the address of something: file:/run/secrets/db, https://auth.example.com, hash:/etc/postfix/sasl_passwd.
	place = regexp.MustCompile(`^(?:[a-z]+:){1,2}/[^?@\s]*$`)
	// keyFile matches a file name.
	keyFile = regexp.MustCompile(`(?i)^(?:[A-Z]:)?[\w./\\~-]+\.(?:pem|key|crt|cer|p12|pfx|jks|json|gpg|asc|txt|env|ya?ml)$`)
	// yamlLink matches an alias or an anchor, which are not in quotes.
	yamlLink = regexp.MustCompile(`:\s*[*&][A-Za-z_][\w-]*\s*(?:#.*)?$`)
	// plainWords matches words, not random text: changeme, password123, your-super-secret-key.
	plainWords = regexp.MustCompile(`^(?:[A-Z]{2,}|[A-Z]?[a-z]+(?:[A-Z][a-z]{3,})*)(?:[-_ .!@]+(?:[A-Z]{2,}|[A-Z]?[a-z]+(?:[A-Z][a-z]{3,})*|[0-9]{1,4}[a-z]*)|[0-9]{1,4}(?:[-_ .!@]|$))*[!@#$]*$|(?i)^p[a@]ssw[0o]rd[0-9!]*$`)
	// sampleFile matches documents, examples and tests. A program that runs does not read them.
	sampleFile = regexp.MustCompile(`(?i)(?:^|/)(?:testdata|__tests__|__mocks__|fixtures?|examples?|samples?|tests?|specs?)/|example[^/]*$|sample[^/]*$|template[^/]*$|\.(?:dist|tmpl|tpl)(?:\.[^/]*)?$|[._-](?:test|spec)\.[^/]+$|(?:^|/)(?:test_[^/]*|conftest)\.py$|\.(?:md|mdx|rst|adoc)$`)

	// placeName and settingName match names around a password or a token that hold none themselves: tokenUrl,
	// PASSWORD_POLICY. The values of the first can look like a key, those of the second cannot.
	placeName   = regexp.MustCompile(`(?i)(?:^|[-_.])(?:ids?|ur[il]s?|files?|paths?|dir|names?|issuer|audience|hash(?:er|ers|ing|es)?)$`)
	settingName = regexp.MustCompile(`(?i)(?:^|[-_.])(?:type|kind|expiry|expir(?:es?|ation|ing)(?:[-_](?:in|at|on|after|time))?|exp|scopes?|hint|endpoint|enabled|count|length|len|mode|prefix(?:es)?|suffix|helper|format|command|cmd|ttl|lifetime|seconds|minutes|hours|days|limit|timeout|interval|duration|secure|httponly|samesite|algorithms?|header|provider|` +
		`polic(?:y|ies)|encryption|required|requirements?|strength|validat(?:or|ors|ion)|rules?|complexity|pattern|regex|schema|field|column|label|placeholder|prompt|method|strategy|generator|iterations|rounds|cost|min|max|maps|location|changed)$`)
	// secretID matches the second half of a login to HashiCorp Vault. That of an Azure application is only a number.
	secretID = regexp.MustCompile(`(?i)(?:^|[-_.])secret[-_]?id$`)
	azureID  = regexp.MustCompile(`(?i)client[-_]?secret[-_]?id$`)
	uuid     = regexp.MustCompile(`(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	// passingToken matches tokens that are no way in: those of pages and of forms, and the special ones of language models.
	passingToken = regexp.MustCompile(`(?i)(?:^|[-_])(?:page|sort|cancell?ation|continuation|cursor|next|csrf|xsrf|eos|bos|pad|unk|sep|cls|mask|stop|design)[-_]tokens?$`)
	// passwordAction matches what a program does with a password: RESET_PASSWORD: "reset-password".
	passwordAction = regexp.MustCompile(`(?i)^(?:reset|forgot|forgotten|lost|change|update|set|create|verify|confirm|check|validate|invalid|wrong|incorrect|missing|weak|generate|show|hide|toggle|enter|repeat|require)[-_]?passw(?:or)?d$`)
	// entryName matches a setting that names a Kubernetes secret or an entry of one: passwordKey: redis-password.
	entryName = regexp.MustCompile(`(?i)passw(?:or)?d[-_]?(?:secret|key)$|(?:^|[-_])(?:existing|pull|tls)[-_]?secrets?$`)
	// headerName matches the name of an HTTP header.
	headerName = regexp.MustCompile(`(?i)^(?:x-[a-z-]+|authorization)$`)

	// clientName matches settings that a build puts into the pages of a website.
	clientName = regexp.MustCompile(`^(?:NEXT_PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC|PUBLIC|VITE|REACT_APP|VUE_APP|GATSBY)_`)
	// publicKeyName matches keys that are for everybody.
	publicKeyName = regexp.MustCompile(`(?i)(?:^|[-_.])(?:public|publishable|pub|site|anon)[-_]?key(?:[-_]?(?:pem|base64|b64))?$`)
	// notOpen matches the names of keys that nobody may have, also in a page.
	notOpen = regexp.MustCompile(`SECRET|PRIVATE|SERVICE|ADMIN|PASS|MASTER`)

	humps = regexp.MustCompile(`([a-z0-9])([A-Z])`)
)

// inWords writes passwordFile as password_File.
func inWords(name string) string { return humps.ReplaceAllString(name, "${1}_$2") }

// namesNoSecret reports whether a name around a password or a token says that its value is another thing.
func namesNoSecret(name, val string) bool {
	name = inWords(name)
	return placeName.MatchString(name) || passingToken.MatchString(name) || settingName.MatchString(name) && !looksLikeKey(val)
}

// looksLikeKey reports whether a value is random or has the format of a vendor.
func looksLikeKey(val string) bool {
	return credfile.IsRandom(val) || hasAIKeyPrefix(val) ||
		slices.ContainsFunc(highConfidenceTokenPatterns, func(p tokenPattern) bool { return p.re.MatchString(val) })
}

// isSecretID reports whether an entry is the secret ID of a Vault AppRole. The SecretId of Tencent Cloud, which begins
// with AKID, is the name of a key.
func isSecretID(name, val string) bool {
	name = inWords(name)
	return secretID.MatchString(name) && !azureID.MatchString(name) && !strings.HasPrefix(val, "AKID") && (uuid.MatchString(val) || credfile.IsRandom(val))
}

// openName reports whether a key is one that everybody may have, by its name and kind.
func openName(name, kind string) bool {
	if publicKeyName.MatchString(inWords(name)) || name == "GOOGLE_APPLICATION_CREDENTIALS" { // the path of a file
		return true
	}
	prefix := clientName.FindString(name)
	rest := name[len(prefix):]
	return prefix != "" && kind == KindLongLivedAPIToken && !notOpen.MatchString(rest) && !credfile.IsKnownLLMKeyName(rest)
}

// noKeyValues are fingerprints of what programs get in place of a key when the service that they use asks for none, and of
// what samples have.
var noKeyValues = func() map[string]bool {
	out := map[string]bool{}
	for _, v := range strings.Fields(`none EMPTY not-needed not_needed none-needed no-key no-key-required sk-no-key-required sk-not-needed not-required
		not-used unused dummy dummy-key dummy_key sk-dummy fake fake-key fake_key sk-fake sk-fake-key placeholder anything ollama lm-studio
		REPLACE_ME REPLACEME replace_me replace-me your-api-key your_api_key YOUR_API_KEY your-api-key-here your_api_key_here`) {
		out[credfile.Fingerprint([]byte(v))] = true
	}
	return out
}()

// isNoKey reports whether an entry has one of those values. As a password or a secret of the program itself, such a value
// opens the door.
func isNoKey(name, fingerprint string) bool {
	return noKeyValues[fingerprint] && !credfile.IsPasswordName(name) && !notOpen.MatchString(strings.ToUpper(name))
}

// holdsNoSecret reports whether what a file has under a name is no secret that opens anything.
func holdsNoSecret(location, key, val string) bool {
	val = strings.TrimSpace(val)
	words := plainWords.MatchString(val)
	switch {
	case isPlaceholderOrReference(val), isExampleVendorToken(val), words && sampleFile.MatchString(location):
		return true
	case strings.HasPrefix(val, "pk_live_"), strings.HasPrefix(val, "pk_test_"), headerName.MatchString(val):
		return true
	// A token called by its own name is the name of a field: "id_token": "id_token". Some people do use such a secret.
	case strings.EqualFold(inWords(key), inWords(val)) && strings.ContainsAny(inWords(key), "-_") && !credfile.IsPasswordName(key) &&
		!strings.Contains(strings.ToUpper(key), "SECRET"):
		return true
	case words && (passwordAction.MatchString(key) || entryName.MatchString(key)):
		return true
	// The scripts of a package: "reset-password": "node scripts/reset.js".
	case strings.Contains(val, " ") && (path.Base(location) == "package.json" || path.Base(location) == "composer.json"):
		return true
	}
	return false
}
