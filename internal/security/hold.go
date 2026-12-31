package security

import "os"

// Hold holds the lock file at path until release is called or this process ends. Several processes can hold it shared, and
// only one can hold it alone. It does not wait.
func Hold(path string, alone bool) (release func(), err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f, alone, 0); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
