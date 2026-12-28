package dashboard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
)

// provider is a company that rents out servers. Its logo is assets/providers/<id>, and providers.js has its name.
type provider struct {
	id    string
	words []string // in the name that a person gave a server
	hosts []string // domains in the reverse DNS of its addresses
}

var providers = []provider{
	{"aws", []string{"aws", "amazon", "lightsail", "亚马逊"}, []string{"amazonaws.com"}},
	{"gcp", []string{"gcp", "gce", "google", "谷歌"}, []string{"googleusercontent.com"}},
	{"azure", []string{"azure", "az", "微软"}, []string{"cloudapp.azure.com", "cloudapp.net"}},
	{"oracle", []string{"oracle", "oci", "甲骨文"}, []string{"oraclevcn.com", "oraclecloud.com"}},
	{"digitalocean", []string{"digitalocean", "droplet"}, []string{"digitalocean.com"}},
	{"vultr", []string{"vultr"}, []string{"vultrusercontent.com", "vultr.com"}},
	{"linode", []string{"linode", "akamai"}, []string{"linodeusercontent.com", "linode.com"}},
	{"hetzner", []string{"hetzner"}, []string{"your-server.de", "hetzner.com", "hetzner.de"}},
	{"ovh", []string{"ovh", "kimsufi", "soyoustart"}, []string{"ovh.net", "ovh.ca", "ovh.us", "kimsufi.com"}},
	{"contabo", []string{"contabo"}, []string{"contaboserver.net", "contabo.net", "contabo.host"}},
	{"scaleway", []string{"scaleway"}, []string{"scaleway.com", "scw.cloud", "poneytelecom.eu"}},
	{"netcup", []string{"netcup"}, []string{"netcup.net", "yourvserver.net", "ultrasrv.de", "happysrv.de"}},
	{"hostinger", []string{"hostinger"}, []string{"hstgr.cloud", "hostinger.com"}},
	{"ionos", []string{"ionos"}, []string{"ionos.com", "kundenserver.de", "onlinehome-server.info"}},
	{"upcloud", []string{"upcloud"}, []string{"upcloud.host"}},
	{"racknerd", []string{"racknerd", "rn"}, []string{"racknerd.com"}},
	{"bandwagon", []string{"bandwagon", "bwh", "bwg", "搬瓦工"}, []string{"16clouds.com", "bandwagonhost.com"}},
	{"dmit", []string{"dmit"}, []string{"dmit.com", "dmit.io"}},
	{"dedione", []string{"dedione"}, []string{"dedione.com"}},
	{"ppflight", []string{"ppflight", "ppf"}, []string{"ppflight.com"}},
	{"cloudcone", []string{"cloudcone"}, []string{"cloudcone.com"}},
	{"buyvm", []string{"buyvm", "frantech"}, []string{"buyvm.net", "frantech.ca"}},
	{"rainyun", []string{"rainyun", "雨云"}, []string{"rainyun.com"}},
	{"aliyun", []string{"aliyun", "alibaba", "alicloud", "阿里云"}, []string{"aliyun.com", "alibabacloud.com"}},
	{"tencent", []string{"tencent", "qcloud", "腾讯云"}, []string{"tencent.com", "myqcloud.com"}},
	{"huawei", []string{"huawei", "华为云"}, []string{"huaweicloud.com", "hwclouds-dns.com"}},
	{"volcengine", []string{"volcengine", "volc", "火山"}, []string{"volcengine.com"}},
	{"ucloud", []string{"ucloud", "优刻得"}, []string{"ucloud.cn"}},
	{"ntt", []string{"ntt"}, []string{"ntt.net", "ntt.com", "ntt.eu", "verio.net"}},
	{"att", []string{"att"}, []string{"sbcglobal.net", "att.net"}},
}

const (
	wholeWord   = 5 // shorter words count only when they stand alone: "az-1" is at Azure, "plaza" is not
	reverseWait = 10 * time.Second
)

func knownProvider(id string) bool {
	return slices.ContainsFunc(providers, func(p provider) bool { return p.id == id })
}

// providerIn finds a provider in the name of a server.
func providerIn(name string) string {
	name = strings.ToLower(name)
	alone := strings.FieldsFunc(name, func(r rune) bool { return !unicode.IsLetter(r) })
	for _, p := range providers {
		for _, w := range p.words {
			if slices.Contains(alone, w) || (len(w) >= wholeWord && strings.Contains(name, w)) {
				return p.id
			}
		}
	}
	return ""
}

func providerAt(hosts []string) string {
	for _, h := range hosts {
		h = "." + strings.ToLower(strings.TrimSuffix(h, "."))
		for _, p := range providers {
			if slices.ContainsFunc(p.hosts, func(d string) bool { return strings.HasSuffix(h, "."+d) }) {
				return p.id
			}
		}
	}
	return ""
}

// providerOf asks the reverse DNS of an address once. The page learns of the answer when it is there.
func (s *Server) providerOf(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if s.cfg.Reverse == nil || err != nil || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return ""
	}
	s.reverseMu.Lock()
	defer s.reverseMu.Unlock()
	if id, ok := s.reverse[ip]; ok {
		return id
	}
	if s.reverse == nil {
		s.reverse = make(map[string]string)
	}
	s.reverse[ip] = ""
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), reverseWait)
		defer cancel()
		hosts, err := s.cfg.Reverse(ctx, ip)
		id := providerAt(hosts)
		var dns *net.DNSError
		s.reverseMu.Lock()
		if err != nil && !(errors.As(err, &dns) && dns.IsNotFound) {
			delete(s.reverse, ip) // the next page asks again
		} else {
			s.reverse[ip] = id
		}
		s.reverseMu.Unlock()
		if id != "" {
			s.PublishEvent(StreamEvent{Kind: "info", Summary: "Provider of a server found"})
		}
	}()
	return ""
}
