package upkeep

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"time"
)

const (
	maxPacked     = 32 << 30 // bytes in one backup
	maxPackedFile = 100_000
	maxSecret     = 16 << 20
)

// Item is one file of a backup: the one at Path, or Data when Path is empty.
type Item struct {
	Name string // with slashes, below the top of the backup
	Path string
	Data []byte
}

// Pack writes items into w as one encrypted file.
func Pack(w io.Writer, password string, made time.Time, items []Item) error {
	sealed, err := seal(w, password)
	if err != nil {
		return err
	}
	squeezed := gzip.NewWriter(sealed)
	out := tar.NewWriter(squeezed)
	for _, item := range items {
		if err := packOne(out, made, item); err != nil {
			return fmt.Errorf("upkeep: pack %s: %w", item.Name, err)
		}
	}
	return errors.Join(out.Close(), squeezed.Close(), sealed.Close())
}

func packOne(out *tar.Writer, made time.Time, item Item) error {
	var in io.Reader = bytes.NewReader(item.Data)
	size := int64(len(item.Data))
	if item.Path != "" {
		f, err := os.Open(item.Path)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("not a file")
		}
		// A log that grows meanwhile is packed up to where it ended now.
		in, size = io.LimitReader(f, info.Size()), info.Size()
	}
	if err := out.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: item.Name, Mode: 0o600, Size: size, ModTime: made, Format: tar.FormatPAX}); err != nil {
		return err
	}
	_, err := io.Copy(out, in)
	return err
}

// Unpack writes the files of a backup below dir, which is empty. Those that are named in secret it returns instead: they
// never lie on the disk in plain text. After an error the files are not all there.
func Unpack(r io.Reader, password, dir string, secret ...string) (map[string][]byte, error) {
	opened, err := unseal(r, password)
	if err != nil {
		return nil, err
	}
	// A backup that was made elsewhere names its files. None of them gets out of dir.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	plain, err := gzip.NewReader(opened)
	if err != nil {
		return nil, damaged(err)
	}
	in := tar.NewReader(plain)
	left := int64(maxPacked)
	held := map[string][]byte{}
	for n := 0; ; n++ {
		h, err := in.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, damaged(err)
		}
		if n >= maxPackedFile || h.Size > left || h.Typeflag != tar.TypeReg || !fs.ValidPath(h.Name) || h.Name == "." {
			return nil, ErrDamaged
		}
		left -= h.Size
		if !slices.Contains(secret, h.Name) {
			if err := unpackOne(root, h.Name, in); err != nil {
				return nil, err
			}
			continue
		}
		if h.Size > maxSecret || held[h.Name] != nil {
			return nil, ErrDamaged
		}
		if held[h.Name], err = io.ReadAll(in); err != nil {
			return nil, damaged(err)
		}
	}
	// The end of the file proves that nothing was cut off.
	if _, err := io.Copy(io.Discard, plain); err != nil {
		return nil, damaged(err)
	}
	if _, err := io.Copy(io.Discard, opened); err != nil {
		return nil, damaged(err)
	}
	return held, nil
}

func unpackOne(root *os.Root, name string, in io.Reader) error {
	if err := root.MkdirAll(path.Dir(name), 0o700); err != nil {
		return err
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, in); err != nil {
		_ = f.Close()
		return damaged(err)
	}
	return f.Close()
}

// damaged tells a file that is not whole from a disk that is full.
func damaged(err error) error {
	var disk *fs.PathError
	if errors.As(err, &disk) {
		return err
	}
	return ErrDamaged
}
