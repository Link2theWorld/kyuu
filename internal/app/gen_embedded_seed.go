//go:build ignore

// gen_embedded_seed writes embedded_seed.go from the demo intelligence, demo fixtures, and
// onboarding scripts that binaries use when they run outside the repository.
// Run `go generate ./internal/app` after changing any of seedFiles.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var seedFiles = []string{
	"demo/intel/epss_seed.json",
	"demo/intel/kev_seed.json",
	"demo/intel/osv_seed.json",
	"demo/fixtures/manifest.json",
	"demo/fixtures/host-01/host_snapshot.json",
	"demo/fixtures/host-01/external_view.json",
	"demo/fixtures/host-02/host_snapshot.json",
	"demo/fixtures/host-02/external_view.json",
	"demo/fixtures/host-03/host_snapshot.json",
	"demo/fixtures/host-03/external_view.json",
	"scripts/kyuu-target-init.sh",
	"scripts/kyuu-readonly-collect.sh",
	"scripts/kyuu-enforce.sh",
	"scripts/kyuu-target-init.ps1",
}

func main() {
	root := filepath.Join("..", "..")
	var archive bytes.Buffer
	gz, err := gzip.NewWriterLevel(&archive, gzip.BestCompression)
	if err != nil {
		log.Fatal(err)
	}
	tw := tar.NewWriter(gz)
	for _, name := range seedFiles {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			log.Fatal(err)
		}
		mode := int64(0o644)
		if strings.HasSuffix(name, ".sh") {
			mode = 0o755
		}
		hdr := &tar.Header{
			Name:     name,
			Mode:     mode,
			Size:     int64(len(data)),
			ModTime:  time.Unix(0, 0),
			Typeflag: tar.TypeReg,
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			log.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			log.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		log.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		log.Fatal(err)
	}

	enc := base64.StdEncoding.EncodeToString(archive.Bytes())
	var out strings.Builder
	out.WriteString("// Code generated from repo demo/intel, demo/fixtures, and scripts seed assets; DO NOT EDIT.\n")
	out.WriteString("package app\n\nconst embeddedSeedTarGzBase64 = \"\" +\n")
	for i := 0; i < len(enc); i += 100 {
		end := min(i+100, len(enc))
		out.WriteString("\t\"" + enc[i:end] + "\"")
		if end < len(enc) {
			out.WriteString(" +")
		}
		out.WriteString("\n")
	}
	if err := os.WriteFile("embedded_seed.go", []byte(out.String()), 0o644); err != nil {
		log.Fatal(err)
	}
}
