//go:build !windows

package privfile

import "os"

// Restrict setzt den Modus 0600.
func Restrict(path string) error {
	return os.Chmod(path, 0o600)
}

// Ensure ist ausserhalb von Windows ein No-op: bestehende Modi bleiben, wie sie sind.
func Ensure(path string, dryRun bool) (changed bool, err error) {
	return false, nil
}
