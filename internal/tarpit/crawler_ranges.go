package tarpit

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	maxCrawlerRangeFileBytes = 2 << 20
	maxCrawlerRangeFiles     = 64
	maxCrawlerRangePrefixes  = 65536
)

// Environment variables read by DetectorConfigFromEnv for `kyuu tarpit`.
const (
	// EnvTarpitCrawlerRanges names a local file or directory with crawler IP ranges.
	EnvTarpitCrawlerRanges = "KYUU_TARPIT_CRAWLER_RANGES"
	// EnvTarpitReplayMinNetworks overrides DetectorConfig.ReplayMinNetworks (2 to 256).
	EnvTarpitReplayMinNetworks = "KYUU_TARPIT_REPLAY_MIN_NETWORKS"
	// EnvTarpitReplayWindow overrides DetectorConfig.ReplayWindow (Go duration, 30s to 1h).
	EnvTarpitReplayWindow = "KYUU_TARPIT_REPLAY_WINDOW"
)

// DetectorConfigFromEnv builds the optional detector settings of `kyuu tarpit` from KYUU_TARPIT_* variables.
// Unset variables keep the defaults. It reads local files only.
func DetectorConfigFromEnv(getenv func(string) string) (DetectorConfig, error) {
	var cfg DetectorConfig
	if getenv == nil {
		return cfg, nil
	}
	if path := strings.TrimSpace(getenv(EnvTarpitCrawlerRanges)); path != "" {
		ranges, err := LoadCrawlerRanges(path)
		if err != nil {
			return DetectorConfig{}, err
		}
		cfg.CrawlerRanges = ranges
	}
	if raw := strings.TrimSpace(getenv(EnvTarpitReplayMinNetworks)); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 2 || n > 256 {
			return DetectorConfig{}, fmt.Errorf("tarpit: %s must be an integer from 2 to 256", EnvTarpitReplayMinNetworks)
		}
		cfg.ReplayMinNetworks = n
	}
	if raw := strings.TrimSpace(getenv(EnvTarpitReplayWindow)); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < 30*time.Second || d > time.Hour {
			return DetectorConfig{}, fmt.Errorf("tarpit: %s must be a duration from 30s to 1h", EnvTarpitReplayWindow)
		}
		cfg.ReplayWindow = d
	}
	return cfg, nil
}

// CrawlerRanges holds crawler IP ranges from local files, or those of SearchCrawlerRanges. KYUU does not download ranges
// and does not use reverse DNS.
type CrawlerRanges struct {
	byCrawler map[string][]netip.Prefix // crawler catalog name -> prefixes
	total     int
}

// crawlerRangeDoc accepts two layouts:
//   - operator-published JSON such as {"prefixes":[{"ipv4Prefix":"192.0.2.0/24"},{"ipv6Prefix":"2001:db8::/32"}]},
//     where the file name (gptbot.json, googlebot.json) names the crawler;
//   - KYUU YAML or JSON: {"version":"1","ranges":[{"crawler":"GPTBot","prefixes":["192.0.2.0/24"]}]}.
type crawlerRangeDoc struct {
	Ranges []struct {
		Crawler  string   `yaml:"crawler"`
		Prefixes []string `yaml:"prefixes"`
	} `yaml:"ranges"`
	Prefixes []struct {
		IPv4Prefix string `yaml:"ipv4Prefix"`
		IPv6Prefix string `yaml:"ipv6Prefix"`
	} `yaml:"prefixes"`
}

// LoadCrawlerRanges reads crawler IP ranges from a file, or from the .json, .yaml and .yml files of a directory.
func LoadCrawlerRanges(path string) (*CrawlerRanges, error) {
	path = strings.TrimSpace(path)
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("tarpit: crawler ranges: %w", err)
	}
	files := []string{path}
	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, fmt.Errorf("tarpit: crawler ranges: %w", err)
		}
		files = files[:0]
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			switch strings.ToLower(filepath.Ext(e.Name())) {
			case ".json", ".yaml", ".yml":
				files = append(files, filepath.Join(path, e.Name()))
			}
		}
		sort.Strings(files)
		if len(files) > maxCrawlerRangeFiles {
			return nil, fmt.Errorf("tarpit: crawler ranges: more than %d files in %s", maxCrawlerRangeFiles, path)
		}
	}
	out := &CrawlerRanges{byCrawler: make(map[string][]netip.Prefix)}
	for _, f := range files {
		data, err := readCappedFile(f, maxCrawlerRangeFileBytes)
		if err != nil {
			return nil, err
		}
		if err := out.add(filepath.Base(f), data); err != nil {
			return nil, err
		}
	}
	if out.total == 0 {
		return nil, fmt.Errorf("tarpit: crawler ranges: no prefixes in %s", path)
	}
	return out, nil
}

// ParseCrawlerRanges parses one range document. name is its file name, which names the crawler for
// operator-published files.
func ParseCrawlerRanges(name string, data []byte) (*CrawlerRanges, error) {
	out := &CrawlerRanges{byCrawler: make(map[string][]netip.Prefix)}
	if len(data) > maxCrawlerRangeFileBytes {
		return nil, fmt.Errorf("tarpit: crawler ranges %s: larger than %d bytes", name, maxCrawlerRangeFileBytes)
	}
	if err := out.add(name, data); err != nil {
		return nil, err
	}
	return out, nil
}

func readCappedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("tarpit: crawler ranges: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("tarpit: crawler ranges: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("tarpit: crawler ranges %s: larger than %d bytes", filepath.Base(path), maxBytes)
	}
	return data, nil
}

func (r *CrawlerRanges) add(name string, data []byte) error {
	var doc crawlerRangeDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("tarpit: crawler ranges %s: %w", name, err)
	}
	if len(doc.Prefixes) == 0 && len(doc.Ranges) == 0 {
		return fmt.Errorf("tarpit: crawler ranges %s: no prefixes", name)
	}
	if len(doc.Prefixes) > 0 {
		stem := strings.TrimSuffix(name, filepath.Ext(name))
		crawler, ok := crawlerByName(stem)
		if !ok {
			return fmt.Errorf("tarpit: crawler ranges %s: file name does not name a known crawler", name)
		}
		for _, p := range doc.Prefixes {
			for _, raw := range []string{p.IPv4Prefix, p.IPv6Prefix} {
				if strings.TrimSpace(raw) == "" {
					continue
				}
				if err := r.addPrefix(name, crawler, raw); err != nil {
					return err
				}
			}
		}
	}
	for _, rg := range doc.Ranges {
		crawler, ok := crawlerByName(rg.Crawler)
		if !ok {
			return fmt.Errorf("tarpit: crawler ranges %s: unknown crawler %q", name, truncateUTF8(rg.Crawler, 64))
		}
		for _, raw := range rg.Prefixes {
			if err := r.addPrefix(name, crawler, raw); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *CrawlerRanges) addPrefix(name, crawler, raw string) error {
	if r.total >= maxCrawlerRangePrefixes {
		return fmt.Errorf("tarpit: crawler ranges: more than %d prefixes", maxCrawlerRangePrefixes)
	}
	p, err := parseRangePrefix(raw)
	if err != nil {
		return fmt.Errorf("tarpit: crawler ranges %s: invalid prefix %q", name, truncateUTF8(strings.TrimSpace(raw), 64))
	}
	r.byCrawler[crawler] = append(r.byCrawler[crawler], p)
	r.total++
	return nil
}

func parseRangePrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "/") {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		addr = addr.Unmap().WithZone("")
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// Crawlers returns the crawler names that have ranges loaded.
func (r *CrawlerRanges) Crawlers() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.byCrawler))
	for name := range r.byCrawler {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// PrefixCount returns the number of loaded prefixes.
func (r *CrawlerRanges) PrefixCount() int {
	if r == nil {
		return 0
	}
	return r.total
}

// Contains reports whether ip lies inside the loaded ranges of crawler. known is false when no ranges are
// loaded for crawler or ip does not parse.
func (r *CrawlerRanges) Contains(crawler, ip string) (inside, known bool) {
	if r == nil {
		return false, false
	}
	prefixes := r.byCrawler[crawler]
	if len(prefixes) == 0 {
		if name, ok := crawlerByName(crawler); ok {
			prefixes = r.byCrawler[name]
		}
	}
	if len(prefixes) == 0 {
		return false, false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false, false
	}
	addr = addr.Unmap().WithZone("")
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true, true
		}
	}
	return false, true
}

// outside reports whether ip is outside the loaded ranges of crawler; false when no ranges are loaded.
func (r *CrawlerRanges) outside(crawler, ip string) bool {
	inside, known := r.Contains(crawler, ip)
	return known && !inside
}
