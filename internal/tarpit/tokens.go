package tarpit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"
)

const (
	// maxTokenCandidates bounds how many token-shaped strings of one request are verified. A verification
	// costs two HMAC-SHA256 computations.
	maxTokenCandidates = 16
	// maxTokenCounter is the largest pagination depth or MFA step a token carries (24 bits).
	maxTokenCounter = 1<<24 - 1
	// counterPayloadLen is a 2-byte context tag followed by a 3-byte counter.
	counterPayloadLen = 5
)

// tokenEncoding turns token bytes into text. Every encoding uses only [A-Za-z0-9_-], so tokens survive
// query strings, JSON, forms, and GraphQL documents without escaping.
type tokenEncoding struct {
	encode func([]byte) string
	decode func(string) ([]byte, error)
}

var (
	lowerBase32    = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	crockfordUpper = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)
	// wordlessBase32 leaves out e, i, o, and u so a random value never spells a word.
	wordlessBase32 = base32.NewEncoding("0123456789abcdfghjklmnpqrstvwxyz").WithPadding(base32.NoPadding)

	tokenEncodings = []tokenEncoding{
		{encode: base64.RawURLEncoding.EncodeToString, decode: base64.RawURLEncoding.DecodeString},
		{encode: hex.EncodeToString, decode: hex.DecodeString},
		{encode: lowerBase32.EncodeToString, decode: lowerBase32.DecodeString},
		{encode: crockfordUpper.EncodeToString, decode: crockfordUpper.DecodeString},
	}
)

// tokenCodec mints and verifies opaque tokens that carry a short payload. The payload is encrypted with a
// keystream derived from its own truncated HMAC, so consecutive tokens share no visible bytes, and a token
// that this deployment did not mint fails verification.
type tokenCodec struct {
	macKey     []byte
	encKey     []byte
	prefix     string
	enc        tokenEncoding
	macLen     int
	payloadLen int
	textLen    int
}

func newTokenCodec(root []byte, label, prefix string, enc tokenEncoding, macLen, payloadLen int) tokenCodec {
	t := tokenCodec{
		macKey:     deriveKey(root, label+"/mac"),
		encKey:     deriveKey(root, label+"/enc"),
		prefix:     prefix,
		enc:        enc,
		macLen:     macLen,
		payloadLen: payloadLen,
	}
	t.textLen = len(prefix) + len(enc.encode(make([]byte, macLen+payloadLen)))
	return t
}

func deriveKey(root []byte, label string) []byte {
	mac := hmac.New(sha256.New, root)
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

// mint returns the token for payload, which must be payloadLen bytes.
func (t tokenCodec) mint(payload []byte) string {
	raw := make([]byte, 0, t.macLen+t.payloadLen)
	raw = append(raw, deriveKey(t.macKey, string(payload))[:t.macLen]...)
	stream := deriveKey(t.encKey, string(raw))
	for i, b := range payload {
		raw = append(raw, b^stream[i])
	}
	return t.prefix + t.enc.encode(raw)
}

// parse returns the payload of a token minted by this deployment. The length and prefix checks reject
// ordinary strings before any HMAC is computed.
func (t tokenCodec) parse(token string) ([]byte, bool) {
	if len(token) != t.textLen || !strings.HasPrefix(token, t.prefix) {
		return nil, false
	}
	text := token[len(t.prefix):]
	raw, err := t.enc.decode(text)
	if err != nil || len(raw) != t.macLen+t.payloadLen || t.enc.encode(raw) != text {
		return nil, false
	}
	stream := deriveKey(t.encKey, string(raw[:t.macLen]))
	payload := make([]byte, t.payloadLen)
	for i := range payload {
		payload[i] = raw[t.macLen+i] ^ stream[i]
	}
	if !hmac.Equal(deriveKey(t.macKey, string(payload))[:t.macLen], raw[:t.macLen]) {
		return nil, false
	}
	return payload, true
}

// find returns the first valid token among values, then among the token-shaped runs of body.
func (t tokenCodec) find(values map[string]string, body string) (string, []byte, bool) {
	tried := 0
	try := func(s string) ([]byte, bool) {
		if len(s) != t.textLen || !strings.HasPrefix(s, t.prefix) || tried >= maxTokenCandidates {
			return nil, false
		}
		tried++
		return t.parse(s)
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := strings.TrimSpace(values[k])
		if payload, ok := try(v); ok {
			return v, payload, true
		}
	}
	for start := 0; start < len(body); {
		if !isTokenByte(body[start]) {
			start++
			continue
		}
		end := start
		for end < len(body) && isTokenByte(body[end]) {
			end++
		}
		if payload, ok := try(body[start:end]); ok {
			return body[start:end], payload, true
		}
		start = end
	}
	return "", nil, false
}

func isTokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// counterPayload packs a context tag and a counter. The tag makes tokens of different routes differ.
func counterPayload(tag uint16, n int) []byte {
	if n < 1 {
		n = 1
	}
	if n > maxTokenCounter {
		n = maxTokenCounter
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(tag)<<24|uint64(n))
	return buf[8-counterPayloadLen:]
}

func counterFromPayload(payload []byte) (int, bool) {
	if len(payload) != counterPayloadLen {
		return 0, false
	}
	n := int(payload[2])<<16 | int(payload[3])<<8 | int(payload[4])
	return n, n >= 1
}
