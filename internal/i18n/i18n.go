package i18n

import (
	"fmt"
	"strings"
	"sync"
)

// Locale identifies a UI language tag (BCP 47), defaulting to English ("en") per PRD Section 11.12.
type Locale string

const (
	// LocaleEN is the canonical English-first locale shipped in KYUU v0.1.
	LocaleEN Locale = "en"
)

// Translator resolves localized UI strings by message key.
type Translator interface {
	Locale() Locale
	Has(key string) bool
	T(key string, args ...any) string
}

// Catalog implements an immutable-feel thread-safe localized message catalog with fallback to LocaleEN.
type Catalog struct {
	locale   Locale
	messages map[string]string
	fallback *Catalog
}

// NewCatalog constructs a message catalog for locale backed by messages and an optional fallback catalog.
func NewCatalog(locale Locale, messages map[string]string, fallback *Catalog) *Catalog {
	copied := make(map[string]string, len(messages))
	for k, v := range messages {
		copied[k] = v
	}
	return &Catalog{
		locale:   locale,
		messages: copied,
		fallback: fallback,
	}
}

// Locale returns this catalog's language tag.
func (c *Catalog) Locale() Locale {
	if c == nil || c.locale == "" {
		return LocaleEN
	}
	return c.locale
}

// Has reports whether key exists directly in this catalog or its fallback.
func (c *Catalog) Has(key string) bool {
	if c == nil {
		return false
	}
	if _, ok := c.messages[key]; ok {
		return true
	}
	if c.fallback != nil {
		return c.fallback.Has(key)
	}
	return false
}

// T resolves key to a localized string, falling back to English and then the raw key if unregistered.
// When args are supplied, fmt.Sprintf formatting is applied to the resolved catalog template.
func (c *Catalog) T(key string, args ...any) string {
	tmpl, ok := c.lookup(key)
	if !ok {
		return key
	}
	if len(args) == 0 {
		return tmpl
	}
	return fmt.Sprintf(tmpl, args...)
}

func (c *Catalog) lookup(key string) (string, bool) {
	if c == nil {
		return "", false
	}
	if val, ok := c.messages[key]; ok {
		return val, true
	}
	if c.fallback != nil {
		return c.fallback.lookup(key)
	}
	return "", false
}

// Keys returns a snapshot of all message keys defined directly in this catalog.
func (c *Catalog) Keys() []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, len(c.messages))
	for k := range c.messages {
		out = append(out, k)
	}
	return out
}

var (
	regMu       sync.RWMutex
	enCatalog   = NewCatalog(LocaleEN, englishMessages, nil)
	catalogByID = map[Locale]*Catalog{
		LocaleEN: enCatalog,
	}
)

// Default returns the canonical English-first ("en") catalog.
func Default() *Catalog {
	return enCatalog
}

// NormalizeLocale normalizes tags like "en-US" or "EN_gb" to a canonical lowercase base/tag.
func NormalizeLocale(raw string) Locale {
	cleaned := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(raw, "_", "-")))
	if cleaned == "" {
		return LocaleEN
	}
	return Locale(cleaned)
}

// Register installs or replaces a locale catalog for future translations, automatically wiring LocaleEN as fallback.
func Register(locale Locale, messages map[string]string) *Catalog {
	norm := NormalizeLocale(string(locale))
	var fb *Catalog
	if norm != LocaleEN {
		fb = enCatalog
	}
	cat := NewCatalog(norm, messages, fb)
	regMu.Lock()
	catalogByID[norm] = cat
	regMu.Unlock()
	return cat
}

// Get resolves the catalog for locale (matching exact tag, then primary subtag like "en" for "en-US", then LocaleEN).
func Get(locale string) *Catalog {
	norm := NormalizeLocale(locale)
	regMu.RLock()
	defer regMu.RUnlock()

	if cat, ok := catalogByID[norm]; ok {
		return cat
	}
	if idx := strings.IndexByte(string(norm), '-'); idx > 0 {
		base := Locale(norm[:idx])
		if cat, ok := catalogByID[base]; ok {
			return cat
		}
	}
	return enCatalog
}

// T is a convenience helper translating key against the default English catalog.
func T(key string, args ...any) string {
	return enCatalog.T(key, args...)
}
