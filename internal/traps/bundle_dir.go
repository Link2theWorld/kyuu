package traps

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// bundleArtifactNames are the entries KYUU writes at the top of a bundle directory.
var bundleArtifactNames = []string{"deploy.sh", "rollback.sh", "deploy.ps1", "rollback.ps1", "diff.patch", "files", "manifest.json"}

// bundleHostArtifacts are the entries KYUU writes inside a host subdirectory.
var bundleHostArtifacts = map[string]bool{
	"deploy.sh": true, "rollback.sh": true, "deploy.ps1": true, "rollback.ps1": true, "diff.patch": true, "files": true,
}

// bundleScriptHeaders open every deploy and rollback script KYUU writes.
var bundleScriptHeaders = []string{"#!/bin/sh\n# KYUU passive decoy ", "#Requires -Version 5.1\n# KYUU passive decoy "}

var bundleIDRe = regexp.MustCompile(`^bundle_[0-9a-f]{16}$`)

const maxBundleManifestBytes = 16 << 20

// bundleDirCleanup lists the artifacts of the KYUU bundle previously written to a directory.
type bundleDirCleanup struct {
	dir      string
	hostDirs []string // host subdirectories the previous manifest.json lists
	topLevel []string // top-level artifacts other than manifest.json
	manifest bool
}

// CheckBundleDir reports, without changing anything, whether a bundle with the given host subdirectories
// (none for a single host) can be written to dir. See PrepareBundleDir.
func CheckBundleDir(dir string, hostDirs []string) error {
	_, err := inspectBundleDir(dir, hostDirs)
	return err
}

// PrepareBundleDir removes what the previous KYUU bundle wrote to dir and creates dir. Only KYUU's own
// artifacts are removed: deploy.sh, rollback.sh, deploy.ps1, rollback.ps1, diff.patch, files/, and
// manifest.json at the top level, and each host subdirectory the previous manifest.json lists, when it
// holds nothing but those artifacts. Anything it cannot attribute to KYUU makes it refuse without
// removing anything: such artifacts without a KYUU manifest.json, a manifest.json KYUU did not write, a
// listed host subdirectory holding other files, a symlink in place of an artifact, a KYUU host
// subdirectory the manifest does not list, or a subdirectory a new host needs that is not KYUU's.
func PrepareBundleDir(dir string, hostDirs []string) error {
	c, err := inspectBundleDir(dir, hostDirs)
	if err != nil {
		return err
	}
	for _, h := range c.hostDirs {
		if err := os.RemoveAll(filepath.Join(dir, h)); err != nil {
			return fmt.Errorf("traps: remove previous bundle: %w", err)
		}
	}
	for _, name := range c.topLevel {
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("traps: remove previous bundle: %w", err)
		}
	}
	if c.manifest {
		if err := os.Remove(filepath.Join(dir, "manifest.json")); err != nil {
			return fmt.Errorf("traps: remove previous bundle: %w", err)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("traps: mkdir bundle dir: %w", err)
	}
	return nil
}

func inspectBundleDir(dir string, newHostDirs []string) (bundleDirCleanup, error) {
	c := bundleDirCleanup{dir: dir}
	info, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("traps: bundle dir: %w", err)
	}
	if !info.IsDir() {
		return c, fmt.Errorf("traps: bundle dir %s is not a directory", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return c, fmt.Errorf("traps: bundle dir: %w", err)
	}
	present := make(map[string]bool, len(entries))
	for _, e := range entries {
		present[e.Name()] = true
		// On a case-insensitive file system such a name is the artifact's path.
		for _, a := range bundleArtifactNames {
			if e.Name() != a && strings.EqualFold(e.Name(), a) {
				return c, fmt.Errorf("traps: %s was not written by KYUU", filepath.Join(dir, e.Name()))
			}
		}
	}

	for _, name := range bundleArtifactNames {
		if !present[name] {
			continue
		}
		fi, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			return c, fmt.Errorf("traps: bundle dir: %w", err)
		}
		if err := checkArtifactType(filepath.Join(dir, name), name, fi); err != nil {
			return c, err
		}
		if name == "manifest.json" {
			c.manifest = true
		} else {
			c.topLevel = append(c.topLevel, name)
		}
	}
	if !c.manifest && len(c.topLevel) > 0 {
		return c, fmt.Errorf("traps: %s holds %s without a KYUU manifest.json",
			dir, strings.Join(c.topLevel, ", "))
	}
	if c.manifest {
		hosts, err := readBundleManifestHostDirs(filepath.Join(dir, "manifest.json"))
		if err != nil {
			return c, err
		}
		for _, h := range hosts {
			if !present[h] {
				continue
			}
			hostDir := filepath.Join(dir, h)
			fi, err := os.Lstat(hostDir)
			if err != nil {
				return c, fmt.Errorf("traps: bundle dir: %w", err)
			}
			if !fi.IsDir() {
				return c, fmt.Errorf("traps: %s is listed in manifest.json but is not a directory", hostDir)
			}
			if err := checkHostArtifacts(hostDir); err != nil {
				return c, err
			}
			c.hostDirs = append(c.hostDirs, h)
		}
	}

	removed := make(map[string]bool, len(c.hostDirs))
	removedFolded := make(map[string]bool, len(c.hostDirs))
	for _, h := range c.hostDirs {
		removed[h] = true
		removedFolded[strings.ToLower(h)] = true
	}
	for _, e := range entries {
		if !e.IsDir() || removed[e.Name()] || e.Name() == "files" {
			continue
		}
		if isUnlistedHostBundle(filepath.Join(dir, e.Name())) {
			return c, fmt.Errorf("traps: %s holds KYUU deploy scripts that manifest.json does not list",
				filepath.Join(dir, e.Name()))
		}
	}
	for _, h := range newHostDirs {
		if removed[h] {
			continue
		}
		exists := present[h]
		if !exists {
			// On a case-insensitive file system h may name another entry; a host subdirectory removed here is fine.
			_, err := os.Lstat(filepath.Join(dir, h))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return c, fmt.Errorf("traps: bundle dir: %w", err)
			}
			exists = err == nil && !removedFolded[strings.ToLower(h)]
		}
		if exists {
			return c, fmt.Errorf("traps: %s already exists and is not from the previous KYUU bundle", filepath.Join(dir, h))
		}
	}
	return c, nil
}

// checkArtifactType requires files/ to be a directory and every other artifact a regular file.
func checkArtifactType(p, name string, fi fs.FileInfo) error {
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("traps: %s is a symlink, not a KYUU bundle artifact", p)
	}
	if name == "files" {
		if !fi.IsDir() {
			return fmt.Errorf("traps: %s is not a directory", p)
		}
		return nil
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("traps: %s is not a regular file", p)
	}
	return nil
}

// checkHostArtifacts requires a host subdirectory to hold only the artifacts KYUU writes there.
func checkHostArtifacts(hostDir string) error {
	entries, err := os.ReadDir(hostDir)
	if err != nil {
		return fmt.Errorf("traps: bundle dir: %w", err)
	}
	for _, e := range entries {
		p := filepath.Join(hostDir, e.Name())
		if !bundleHostArtifacts[e.Name()] {
			return fmt.Errorf("traps: %s was not written by KYUU", p)
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("traps: bundle dir: %w", err)
		}
		if err := checkArtifactType(p, e.Name(), fi); err != nil {
			return err
		}
	}
	return nil
}

// readBundleManifestHostDirs reads a KYUU manifest.json and returns the host subdirectories it lists.
func readBundleManifestHostDirs(p string) ([]string, error) {
	notKYUU := fmt.Errorf("traps: %s is not a KYUU bundle manifest", p)
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("traps: bundle dir: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBundleManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("traps: bundle dir: %w", err)
	}
	if len(raw) > maxBundleManifestBytes {
		return nil, notKYUU
	}
	var m struct {
		BundleID string `json:"bundle_id"`
		Traps    *[]struct {
			HostDir string `json:"host_dir"`
		} `json:"traps"`
	}
	if err := json.Unmarshal(raw, &m); err != nil || !bundleIDRe.MatchString(m.BundleID) || m.Traps == nil {
		return nil, notKYUU
	}
	seen := make(map[string]bool)
	var hosts []string
	for _, t := range *m.Traps {
		if t.HostDir == "" || seen[t.HostDir] {
			continue
		}
		if !isBundleHostDirName(t.HostDir) {
			return nil, fmt.Errorf("traps: %s lists host_dir %q, which is not a bundle host directory", p, t.HostDir)
		}
		seen[t.HostDir] = true
		hosts = append(hosts, t.HostDir)
	}
	sort.Strings(hosts)
	return hosts, nil
}

// isBundleHostDirName reports whether name can be a host subdirectory: a safe directory name that is
// not one of the top-level bundle artifacts.
func isBundleHostDirName(name string) bool {
	if !bundleHostDirRe.MatchString(name) {
		return false
	}
	for _, a := range bundleArtifactNames {
		if strings.EqualFold(name, a) {
			return false
		}
	}
	return true
}

// isUnlistedHostBundle reports whether dir looks like a KYUU host subdirectory: only host artifacts,
// and a deploy or rollback script that opens with a KYUU header.
func isUnlistedHostBundle(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	scripts := 0
	for _, e := range entries {
		if !bundleHostArtifacts[e.Name()] {
			return false
		}
		if e.Name() != "files" && e.Name() != "diff.patch" && hasBundleScriptHeader(filepath.Join(dir, e.Name())) {
			scripts++
		}
	}
	return scripts > 0
}

func hasBundleScriptHeader(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 64)
	n, _ := io.ReadFull(f, buf)
	head := string(buf[:n])
	for _, h := range bundleScriptHeaders {
		if strings.HasPrefix(head, h) {
			return true
		}
	}
	return false
}
