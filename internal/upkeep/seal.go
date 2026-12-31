// Package upkeep keeps KYUU itself in order: backups of what it knows, news about new versions, and a way to notice that it
// does not run.
package upkeep

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"github.com/Link2theWorld/kyuu/internal/security"
)

// A sealed file is one line that says how the key comes from the password, and then pieces of ciphertext. The nonce of a
// piece holds its number and whether it is the last one, so a file with pieces that are missing, swapped or cut off does not
// open. The salt, and with it the key, is new for every file.
const (
	sealMagic = "KYUU backup 1 "
	pieceSize = 64 << 10
	maxHeader = 512
)

var (
	// ErrNotBackup says that a file is no backup of KYUU.
	ErrNotBackup = errors.New("upkeep: not a backup of KYUU")
	// ErrPassword says that the password does not open the backup.
	ErrPassword = errors.New("upkeep: the password does not open this backup")
	// ErrDamaged says that a backup is not whole.
	ErrDamaged = errors.New("upkeep: the backup is damaged or cut off")
)

type sealHeader struct {
	security.Argon2Params
	Salt string `json:"salt"`
}

// sealParams cost more than those of the vault: a backup lies around in places that KYUU does not know.
var sealParams = security.Argon2Params{Time: 3, MemoryKiB: 128 * 1024, Threads: 4}

func pieceNonce(size int, n uint64, last bool) []byte {
	nonce := make([]byte, size)
	if last {
		nonce[0] = 1
	}
	binary.BigEndian.PutUint64(nonce[size-8:], n)
	return nonce
}

func newAEAD(password string, h sealHeader) (cipher.AEAD, error) {
	salt, err := base64.StdEncoding.DecodeString(h.Salt)
	if err != nil {
		return nil, ErrNotBackup
	}
	key, err := security.DeriveKeyArgon2id(password, salt, h.Argon2Params)
	if errors.Is(err, security.ErrCorruptedVault) {
		return nil, ErrNotBackup
	}
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type sealer struct {
	w      io.Writer
	aead   cipher.AEAD
	header []byte
	buf    []byte
	n      uint64
}

// seal returns a writer that encrypts into w. The file is whole only after Close.
func seal(w io.Writer, password string) (io.WriteCloser, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	h := sealHeader{sealParams, base64.StdEncoding.EncodeToString(salt)}
	aead, err := newAEAD(password, h)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	header := append(append([]byte(sealMagic), raw...), '\n')
	if _, err := w.Write(header); err != nil {
		return nil, err
	}
	return &sealer{w: w, aead: aead, header: header, buf: make([]byte, 0, pieceSize+aead.Overhead())}, nil
}

func (s *sealer) Write(p []byte) (int, error) {
	written := len(p)
	for len(p) > 0 {
		if len(s.buf) == pieceSize { // more follows, so this is not the last piece
			if err := s.flush(false); err != nil {
				return 0, err
			}
		}
		n := min(len(p), pieceSize-len(s.buf))
		s.buf = append(s.buf, p[:n]...)
		p = p[n:]
	}
	return written, nil
}

func (s *sealer) flush(last bool) error {
	_, err := s.w.Write(s.aead.Seal(s.buf[:0], pieceNonce(s.aead.NonceSize(), s.n, last), s.buf, s.header))
	s.buf = s.buf[:0]
	s.n++
	return err
}

func (s *sealer) Close() error { return s.flush(true) }

type unsealer struct {
	r      *bufio.Reader
	aead   cipher.AEAD
	header []byte
	piece  []byte
	plain  []byte // what of the open piece was not read yet
	n      uint64
	ended  bool
}

// unseal returns a reader of what seal wrote. The first piece already tells whether the password is right.
func unseal(r io.Reader, password string) (io.Reader, error) {
	in := bufio.NewReaderSize(r, pieceSize+64)
	header, err := in.Peek(maxHeader)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	end := bytes.IndexByte(header, '\n') + 1
	if end == 0 || !bytes.HasPrefix(header, []byte(sealMagic)) {
		return nil, ErrNotBackup
	}
	header = bytes.Clone(header[:end])
	_, _ = in.Discard(end)
	var h sealHeader
	if err := json.Unmarshal(header[len(sealMagic):], &h); err != nil {
		return nil, ErrNotBackup
	}
	aead, err := newAEAD(password, h)
	if err != nil {
		return nil, err
	}
	u := &unsealer{r: in, aead: aead, header: header, piece: make([]byte, pieceSize+aead.Overhead())}
	if err := u.next(); err != nil {
		return nil, err
	}
	return u, nil
}

func (u *unsealer) next() error {
	n, err := io.ReadFull(u.r, u.piece)
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		u.ended = true
	case err != nil:
		return err
	default:
		if _, err := u.r.Peek(1); errors.Is(err, io.EOF) {
			u.ended = true
		} else if err != nil {
			return err
		}
	}
	u.plain, err = u.aead.Open(u.piece[:0], pieceNonce(u.aead.NonceSize(), u.n, u.ended), u.piece[:n], u.header)
	if err != nil {
		if u.n == 0 {
			return ErrPassword
		}
		return ErrDamaged
	}
	u.n++
	return nil
}

func (u *unsealer) Read(p []byte) (int, error) {
	for len(u.plain) == 0 {
		if u.ended {
			return 0, io.EOF
		}
		if err := u.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, u.plain)
	u.plain = u.plain[n:]
	return n, nil
}
