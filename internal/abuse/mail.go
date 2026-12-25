package abuse

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"mime"
	"net/mail"
	"path"
	"strings"
	"time"
)

// message writes m as it goes over the wire, with lines that end in CR LF.
func (m Mail) message(from mail.Address, now time.Time) []byte {
	_, domain, _ := strings.Cut(from.Address, "@")
	boundary, id := randomHex(16), randomHex(16)
	var b bytes.Buffer
	line := func(s string) { b.WriteString(s + "\r\n") }
	line("From: " + from.String())
	line("To: " + strings.Join(m.To, ", "))
	line("Subject: " + strings.ReplaceAll(mime.QEncoding.Encode("utf-8", m.Subject), "?= =?", "?=\r\n =?"))
	line("Date: " + now.Format(time.RFC1123Z))
	line("Message-ID: <" + id + "@" + domain + ">")
	line("MIME-Version: 1.0")
	line(`Content-Type: multipart/mixed; boundary="` + boundary + `"`)
	line("")
	part := func(data []byte, headers ...string) {
		line("--" + boundary)
		line(`Content-Type: text/plain; charset="utf-8"`)
		line("Content-Transfer-Encoding: base64")
		for _, h := range headers {
			line(h)
		}
		line("")
		for text := base64.StdEncoding.EncodeToString(data); text != ""; {
			n := min(76, len(text))
			line(text[:n])
			text = text[n:]
		}
	}
	part([]byte(strings.ReplaceAll(m.Text, "\n", "\r\n")))
	if len(m.Data) > 0 {
		part(m.Data, `Content-Disposition: attachment; filename="`+fileName(m.Attachment)+`"`)
	}
	line("--" + boundary + "--")
	return b.Bytes()
}

// fileName is a name that every mail program can show.
func fileName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.", r) {
			return r
		}
		return '-'
	}, path.Base(s))
	if strings.Trim(s, ".-") == "" {
		return "log.txt"
	}
	return s
}

func randomHex(n int) string {
	raw := make([]byte, n)
	_, _ = rand.Read(raw) // does not return an error since Go 1.24
	return hex.EncodeToString(raw)
}

// Signer signs messages (DKIM, RFC 6376), so that other servers can tell that the domain sent them.
type Signer struct {
	Domain, Selector string
	Key              *rsa.PrivateKey
}

const keyBits = 2048

// NewKey makes a key for a Signer, in PEM.
func NewKey() (string, error) {
	key, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// ParseKey reads an RSA key in PEM.
func ParseKey(text string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("abuse: the DKIM key is not in PEM")
	}
	var parsed any
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("abuse: the DKIM key is not an RSA key")
	}
	if key.N.BitLen() < keyBits {
		return nil, fmt.Errorf("abuse: the DKIM key has %d bits, and needs %d", key.N.BitLen(), keyBits)
	}
	return key, nil
}

// Record returns the name and the text of the DNS record that others check a signature with.
func (s *Signer) Record() (name, text string, err error) {
	der, err := x509.MarshalPKIXPublicKey(&s.Key.PublicKey)
	return s.Selector + "._domainkey." + s.Domain, "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der), err
}

// sign puts a signature in front of a message that message wrote.
func (s *Signer) sign(msg []byte, now time.Time) ([]byte, error) {
	head, body, _ := bytes.Cut(msg, []byte("\r\n\r\n"))
	var names []string
	var signed strings.Builder
	for h := range strings.SplitSeq(strings.ReplaceAll(string(head), "\r\n ", " "), "\r\n") {
		name, value, _ := strings.Cut(h, ":")
		names = append(names, strings.ToLower(name))
		signed.WriteString(relaxed(name, value) + "\r\n")
	}
	hash := sha256.Sum256(relaxedBody(body))
	header := fmt.Sprintf("v=1; a=rsa-sha256; c=relaxed/relaxed; d=%s; s=%s; t=%d; h=%s; bh=%s; b=",
		s.Domain, s.Selector, now.Unix(), strings.Join(names, ":"), base64.StdEncoding.EncodeToString(hash[:]))
	signed.WriteString(relaxed("DKIM-Signature", header))
	sum := sha256.Sum256([]byte(signed.String()))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.Key, crypto.SHA256, sum[:])
	if err != nil {
		return nil, err
	}
	// Folded, which the relaxed form allows between the tags and inside b.
	var b bytes.Buffer
	b.WriteString("DKIM-Signature: " + strings.ReplaceAll(header, "; ", ";\r\n\t"))
	for text := base64.StdEncoding.EncodeToString(sig); text != ""; {
		n := min(70, len(text))
		b.WriteString(text[:n])
		if text = text[n:]; text != "" {
			b.WriteString("\r\n\t")
		}
	}
	b.WriteString("\r\n")
	return append(b.Bytes(), msg...), nil
}

// relaxed and relaxedBody are the canonical forms of RFC 6376, 3.4.2 and 3.4.4.
func relaxed(name, value string) string {
	return strings.ToLower(strings.TrimSpace(name)) + ":" + strings.Join(strings.Fields(value), " ")
}

func relaxedBody(body []byte) []byte {
	lines := strings.Split(string(body), "\r\n")
	for i, l := range lines {
		tail := strings.TrimRight(l, " \t")
		var b strings.Builder
		space := false
		for _, c := range []byte(tail) {
			if c == ' ' || c == '\t' {
				space = true
				continue
			}
			if space {
				b.WriteByte(' ')
				space = false
			}
			b.WriteByte(c)
		}
		lines[i] = b.String()
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil
	}
	return []byte(strings.Join(lines, "\r\n") + "\r\n")
}
