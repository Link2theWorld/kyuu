package forensics

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	// EvidenceFormatVersion identifies the schema version of manifest.json.
	EvidenceFormatVersion = 1

	// EncryptedBundleMagic identifies an AES-256-GCM Vault-encrypted evidence envelope.
	EncryptedBundleMagic = "KYUU-EVIDENCE-ENC-V1"

	// DefaultVaultSigningKeyName is the Vault secret key under which the Ed25519 signing keypair is persisted.
	DefaultVaultSigningKeyName = "forensics.ed25519.privkey"

	// LedgerActionBundleSealed is the audit ledger action recorded whenever an evidence bag is sealed.
	LedgerActionBundleSealed = "forensics.bundle_sealed"

	maxTotalArchiveBytes = 256 << 20 // 256 MiB decompression safety cap
	maxSingleEntryBytes  = 64 << 20  // 64 MiB single file cap
)

var (
	// ErrBundleTampered indicates any 1-byte modification, missing/extra artifact, or Merkle root mismatch.
	ErrBundleTampered = errors.New("forensics: evidence bundle integrity check failed (tampered or corrupted)")
	// ErrInvalidSignature indicates Ed25519 signature verification failure on manifest.json.
	ErrInvalidSignature = errors.New("forensics: invalid Ed25519 signature on evidence manifest")
	// ErrInvalidSigningKey indicates a missing or malformed Ed25519 public/private key.
	ErrInvalidSigningKey = errors.New("forensics: invalid or missing Ed25519 key")
	// ErrVaultRequired is returned when EncryptAtRest is requested or an encrypted bundle is verified without a Vault.
	ErrVaultRequired = errors.New("forensics: unlocked security.Vault required for encrypted evidence bundle")
	// ErrLedgerAnchorMissing indicates the sealed bundle anchor was not found or mismatched in security.Ledger.
	ErrLedgerAnchorMissing = errors.New("forensics: bundle seal anchor missing or mismatched in audit ledger")
)

// ManifestFileEntry records the deterministic relative path, byte size, and SHA-256 digest of one archived artifact.
type ManifestFileEntry struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

// ChainOfCustodyRecord captures provenance metadata inside manifest.json.
type ChainOfCustodyRecord struct {
	CollectorActor   string            `json:"collector_actor"`
	CollectorVersion string            `json:"collector_version"`
	Host             string            `json:"host"`
	BootID           string            `json:"boot_id"`
	EncryptedAtRest  bool              `json:"encrypted_at_rest"`
	LedgerAnchored   bool              `json:"ledger_anchored"`
	Metadata         map[string]string `json:"metadata,omitempty"`
}

// EvidenceManifest is the signed canonical manifest (`manifest.json`) inside `.kyuu-evidence.tar.gz`.
type EvidenceManifest struct {
	FormatVersion   int                  `json:"format_version"`
	BundleID        string               `json:"bundle_id"`
	TargetID        string               `json:"target_id"`
	HostMeta        HostForensicMeta     `json:"host_meta"`
	StartedAt       time.Time            `json:"started_at"`
	CompletedAt     time.Time            `json:"completed_at"`
	SealedAt        time.Time            `json:"sealed_at"`
	Files           []ManifestFileEntry  `json:"files"`
	MerkleRoot      string               `json:"merkle_root"`
	Ed25519PubKeyFP string               `json:"ed25519_pubkey_fp"`
	ChainOfCustody  ChainOfCustodyRecord `json:"chain_of_custody"`
}

// BundleOptions configures cryptographic sealing of a forensic evidence bag.
type BundleOptions struct {
	BundleID       string
	TargetID       string
	OutputDir      string
	OutputPath     string
	Snapshot       Snapshot
	Analysis       *AnalysisResult
	ExtraFindings  []core.Finding
	TrapEvents     []core.TrapTriggerEvent
	SigningKey     ed25519.PrivateKey
	SigningKeyName string
	Vault          *security.Vault
	EncryptAtRest  bool
	Ledger         *security.Ledger
	CollectorActor string
	ChainOfCustody map[string]string
	// Config is passed to the analysis that runs when Analysis is nil.
	Config *core.Config
}

// SealedBundle summarizes a newly written, signed, and optionally encrypted & ledger-anchored evidence bag.
type SealedBundle struct {
	BundleID          string                `json:"bundle_id"`
	TargetID          string                `json:"target_id"`
	BundlePath        string                `json:"bundle_path"`
	Encrypted         bool                  `json:"encrypted"`
	MerkleRoot        string                `json:"merkle_root"`
	ManifestSHA256    string                `json:"manifest_sha256"`
	SignatureHex      string                `json:"signature_hex"`
	PublicKey         ed25519.PublicKey     `json:"public_key"`
	PubKeyFingerprint string                `json:"ed25519_pubkey_fp"`
	Manifest          EvidenceManifest      `json:"manifest"`
	Analysis          AnalysisResult        `json:"analysis"`
	LedgerEntry       *security.LedgerEntry `json:"ledger_entry,omitempty"`
}

// VerificationReport holds the cryptographic verification outcome produced by VerifyEvidenceBundle.
type VerificationReport struct {
	Valid             bool             `json:"valid"`
	BundlePath        string           `json:"bundle_path"`
	Encrypted         bool             `json:"encrypted"`
	BundleID          string           `json:"bundle_id"`
	TargetID          string           `json:"target_id"`
	MerkleRoot        string           `json:"merkle_root"`
	ManifestSHA256    string           `json:"manifest_sha256"`
	SignatureHex      string           `json:"signature_hex"`
	PubKeyFingerprint string           `json:"ed25519_pubkey_fp"`
	VerifiedFiles     int              `json:"verified_files"`
	Manifest          EvidenceManifest `json:"manifest"`
	LedgerVerified    bool             `json:"ledger_verified"`
	LedgerSeq         uint64           `json:"ledger_seq,omitempty"`
	LedgerEntryHash   string           `json:"ledger_entry_hash,omitempty"`
}

type encryptedBundleEnvelope struct {
	Magic      string `json:"magic"`
	Version    int    `json:"version"`
	BundleID   string `json:"bundle_id"`
	TargetID   string `json:"target_id,omitempty"`
	Ciphertext string `json:"ciphertext"`
}

func (e encryptedBundleEnvelope) aadBytes() []byte {
	return []byte(fmt.Sprintf("kyuu-forensics-evidence:v%d:%s:%s", e.Version, e.BundleID, e.TargetID))
}

// PubKeyFingerprint returns the canonical 64-character SHA-256 hex fingerprint of an Ed25519 public key.
func PubKeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// ComputeMerkleRoot computes a domain-separated deterministic SHA-256 Merkle Root over sorted artifact entries.
// Leaf nodes use prefix 0x00 (binding path, byte size, and content SHA-256) and internal nodes use prefix 0x01.
func ComputeMerkleRoot(files []ManifestFileEntry) string {
	if len(files) == 0 {
		empty := sha256.Sum256(nil)
		return hex.EncodeToString(empty[:])
	}
	sorted := make([]ManifestFileEntry, len(files))
	copy(sorted, files)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Path < sorted[j].Path
	})

	level := make([][32]byte, len(sorted))
	for i, f := range sorted {
		h := sha256.New()
		h.Write([]byte{0x00})
		h.Write([]byte(f.Path))
		h.Write([]byte{0x00})
		h.Write([]byte(strconv.FormatInt(f.SizeBytes, 10)))
		h.Write([]byte{0x00})
		h.Write([]byte(strings.ToLower(strings.TrimSpace(f.SHA256))))
		var digest [32]byte
		copy(digest[:], h.Sum(nil))
		level[i] = digest
	}

	for len(level) > 1 {
		nextLen := (len(level) + 1) / 2
		next := make([][32]byte, 0, nextLen)
		for i := 0; i < len(level); i += 2 {
			h := sha256.New()
			h.Write([]byte{0x01})
			h.Write(level[i][:])
			if i+1 < len(level) {
				h.Write(level[i+1][:])
			}
			var parent [32]byte
			copy(parent[:], h.Sum(nil))
			next = append(next, parent)
		}
		level = next
	}

	return hex.EncodeToString(level[0][:])
}

// LoadOrCreateSigningKey loads an Ed25519 signing keypair from vault under keyName,
// or generates and stores a new Ed25519 keypair in vault when absent.
func LoadOrCreateSigningKey(vault *security.Vault, keyName string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	if vault == nil {
		return nil, nil, ErrVaultRequired
	}
	kName := strings.TrimSpace(keyName)
	if kName == "" {
		kName = DefaultVaultSigningKeyName
	}
	if vault.Has(kName) {
		encoded, err := vault.Get(kName)
		if err != nil {
			return nil, nil, err
		}
		privBytes, err := decodeKeyMaterial(encoded)
		if err != nil || len(privBytes) != ed25519.PrivateKeySize {
			return nil, nil, fmt.Errorf("%w: stored private key has invalid size", ErrInvalidSigningKey)
		}
		priv := ed25519.PrivateKey(privBytes)
		pub := priv.Public().(ed25519.PublicKey)
		return priv, pub, nil
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if err := vault.Set(kName, base64.StdEncoding.EncodeToString(priv)); err != nil {
		return nil, nil, err
	}
	if err := vault.Set(kName+".pub", base64.StdEncoding.EncodeToString(pub)); err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

func resolveSigningKeypair(opts BundleOptions) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	keyName := strings.TrimSpace(opts.SigningKeyName)
	if keyName == "" {
		keyName = DefaultVaultSigningKeyName
	}
	if len(opts.SigningKey) > 0 {
		if len(opts.SigningKey) != ed25519.PrivateKeySize {
			return nil, nil, fmt.Errorf("%w: expected %d-byte Ed25519 private key, got %d", ErrInvalidSigningKey, ed25519.PrivateKeySize, len(opts.SigningKey))
		}
		priv := append(ed25519.PrivateKey(nil), opts.SigningKey...)
		pub := priv.Public().(ed25519.PublicKey)
		if opts.Vault != nil && !opts.Vault.Has(keyName) {
			_ = opts.Vault.Set(keyName, base64.StdEncoding.EncodeToString(priv))
			_ = opts.Vault.Set(keyName+".pub", base64.StdEncoding.EncodeToString(pub))
		}
		return priv, pub, nil
	}
	if opts.Vault != nil {
		return LoadOrCreateSigningKey(opts.Vault, keyName)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

func resolveVerifyPublicKey(pubKey ed25519.PublicKey, vault *security.Vault) (ed25519.PublicKey, error) {
	if len(pubKey) > 0 {
		if len(pubKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: expected %d-byte Ed25519 public key, got %d", ErrInvalidSigningKey, ed25519.PublicKeySize, len(pubKey))
		}
		return pubKey, nil
	}
	if vault != nil {
		pubKeyName := DefaultVaultSigningKeyName + ".pub"
		if vault.Has(pubKeyName) {
			raw, err := vault.Get(pubKeyName)
			if err == nil {
				if b, dErr := decodeKeyMaterial(raw); dErr == nil && len(b) == ed25519.PublicKeySize {
					return ed25519.PublicKey(b), nil
				}
			}
		}
		if vault.Has(DefaultVaultSigningKeyName) {
			raw, err := vault.Get(DefaultVaultSigningKeyName)
			if err == nil {
				if b, dErr := decodeKeyMaterial(raw); dErr == nil && len(b) == ed25519.PrivateKeySize {
					return ed25519.PrivateKey(b).Public().(ed25519.PublicKey), nil
				}
			}
		}
	}
	return nil, ErrInvalidSigningKey
}

func decodeKeyMaterial(encoded string) ([]byte, error) {
	trimmed := strings.TrimSpace(encoded)
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		return b, nil
	}
	return hex.DecodeString(trimmed)
}

// SealEvidenceBundle packages raw forensic section streams, sanitized structured snapshot, UTC timeline,
// STIX 2.1 bundle, Merkle-root manifest, and Ed25519 signature into an immutable `.kyuu-evidence.tar.gz`
// (or `.kyuu-evidence.tar.gz.enc` when EncryptAtRest is enabled) and optionally anchors it in security.Ledger.
func SealEvidenceBundle(opts BundleOptions) (*SealedBundle, error) {
	if opts.EncryptAtRest && opts.Vault == nil {
		return nil, ErrVaultRequired
	}

	bundleID := strings.TrimSpace(opts.BundleID)
	if bundleID == "" {
		id, err := newRandomUUIDv4()
		if err != nil {
			return nil, err
		}
		bundleID = id
	}

	var analysis AnalysisResult
	if opts.Analysis != nil {
		analysis = *opts.Analysis
	} else {
		snap := opts.Snapshot
		if strings.TrimSpace(opts.TargetID) != "" && strings.TrimSpace(snap.TargetID) == "" {
			snap.TargetID = strings.TrimSpace(opts.TargetID)
		}
		analysis = AnalyzeSnapshotWithConfig(snap, opts.ExtraFindings, opts.TrapEvents, opts.Config)
	}

	targetID := strings.TrimSpace(opts.TargetID)
	if targetID == "" {
		targetID = strings.TrimSpace(analysis.TargetID)
	}
	if targetID == "" {
		targetID = strings.TrimSpace(analysis.Snapshot.TargetID)
	}
	if targetID == "" {
		targetID = defaultStr(analysis.Snapshot.Meta.Hostname, "unknown-target")
	}
	analysis.TargetID = targetID
	analysis.Snapshot.TargetID = targetID

	nowUTC := time.Now().UTC()
	startedAt := analysis.Snapshot.Meta.StartedAt.UTC()
	if startedAt.IsZero() {
		startedAt = nowUTC
		analysis.Snapshot.Meta.StartedAt = startedAt
	}
	completedAt := analysis.Snapshot.Meta.CompletedAt.UTC()
	if completedAt.IsZero() || completedAt.Before(startedAt) {
		completedAt = startedAt
		analysis.Snapshot.Meta.CompletedAt = completedAt
	}
	if analysis.Snapshot.Meta.CollectorVersion == "" {
		analysis.Snapshot.Meta.CollectorVersion = "1.0.0"
	}
	if analysis.Snapshot.Meta.Hostname == "" {
		analysis.Snapshot.Meta.Hostname = targetID
	}
	if analysis.Snapshot.Meta.BootID == "" {
		analysis.Snapshot.Meta.BootID = "unavailable"
	}

	privKey, pubKey, err := resolveSigningKeypair(opts)
	if err != nil {
		return nil, err
	}
	pubKeyFP := PubKeyFingerprint(pubKey)

	// Build payload files in memory (strictly sanitized).
	payloadFiles := make(map[string][]byte)

	// 1. artifacts/<section>.raw
	if len(analysis.Snapshot.RawSections) > 0 {
		for secName, rawContent := range analysis.Snapshot.RawSections {
			cleanName := sanitizeSectionFilename(secName)
			if cleanName == "" {
				continue
			}
			payloadFiles["artifacts/"+cleanName+".raw"] = []byte(SanitizeRawForensicText(rawContent))
		}
	}
	if len(payloadFiles) == 0 {
		// Always ensure at least artifacts/meta.raw exists for self-contained evidence provenance.
		fallbackMeta := fmt.Sprintf("collector_version=%s\nhostname=%s\nboot_id=%s\nstarted_at=%s\ncompleted_at=%s\n",
			analysis.Snapshot.Meta.CollectorVersion,
			analysis.Snapshot.Meta.Hostname,
			analysis.Snapshot.Meta.BootID,
			startedAt.Format(time.RFC3339),
			completedAt.Format(time.RFC3339),
		)
		payloadFiles["artifacts/meta.raw"] = []byte(fallbackMeta)
	}

	// 2. snapshot.json (sanitized structured snapshot)
	sanitizedSnap := analysis.Snapshot.SanitizedCopy()
	snapBytes, err := json.MarshalIndent(sanitizedSnap, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("forensics: marshal snapshot.json: %w", err)
	}
	payloadFiles["snapshot.json"] = append(snapBytes, '\n')

	// 3. timeline.json
	timelineSlice := analysis.Timeline
	if timelineSlice == nil {
		timelineSlice = []TimelineEvent{}
	}
	timelineBytes, err := json.MarshalIndent(timelineSlice, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("forensics: marshal timeline.json: %w", err)
	}
	payloadFiles["timeline.json"] = append(timelineBytes, '\n')

	// 4. stix21.json
	stixBytes, err := ExportSTIX21(bundleID, analysis)
	if err != nil {
		return nil, fmt.Errorf("forensics: export stix21.json: %w", err)
	}
	payloadFiles["stix21.json"] = append(stixBytes, '\n')

	// Sort payload paths deterministically and compute SHA-256 + Merkle Root.
	sortedPaths := make([]string, 0, len(payloadFiles))
	for p := range payloadFiles {
		sortedPaths = append(sortedPaths, p)
	}
	sort.Strings(sortedPaths)

	manifestEntries := make([]ManifestFileEntry, 0, len(sortedPaths))
	for _, p := range sortedPaths {
		data := payloadFiles[p]
		manifestEntries = append(manifestEntries, ManifestFileEntry{
			Path:      p,
			SHA256:    sha256HexBytes(data),
			SizeBytes: int64(len(data)),
		})
	}
	merkleRoot := ComputeMerkleRoot(manifestEntries)

	actor := strings.TrimSpace(opts.CollectorActor)
	if actor == "" {
		actor = "kyuu-forensics"
	}
	var copiedMeta map[string]string
	if len(opts.ChainOfCustody) > 0 {
		copiedMeta = make(map[string]string, len(opts.ChainOfCustody))
		for k, v := range opts.ChainOfCustody {
			copiedMeta[k] = SanitizeRawForensicText(v)
		}
	}

	manifest := EvidenceManifest{
		FormatVersion:   EvidenceFormatVersion,
		BundleID:        bundleID,
		TargetID:        targetID,
		HostMeta:        analysis.Snapshot.Meta,
		StartedAt:       startedAt,
		CompletedAt:     completedAt,
		SealedAt:        nowUTC,
		Files:           manifestEntries,
		MerkleRoot:      merkleRoot,
		Ed25519PubKeyFP: pubKeyFP,
		ChainOfCustody: ChainOfCustodyRecord{
			CollectorActor:   actor,
			CollectorVersion: analysis.Snapshot.Meta.CollectorVersion,
			Host:             analysis.Snapshot.Meta.Hostname,
			BootID:           analysis.Snapshot.Meta.BootID,
			EncryptedAtRest:  opts.EncryptAtRest,
			LedgerAnchored:   opts.Ledger != nil,
			Metadata:         copiedMeta,
		},
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("forensics: marshal manifest.json: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')
	manifestSHA256 := sha256HexBytes(manifestBytes)

	sigBytes := ed25519.Sign(privKey, manifestBytes)
	sigHex := hex.EncodeToString(sigBytes)

	// Build deterministic .tar.gz archive in memory.
	tarGzBytes, err := buildDeterministicTarGz(sortedPaths, payloadFiles, manifestBytes, []byte(sigHex+"\n"), completedAt)
	if err != nil {
		return nil, err
	}

	outPath, err := resolveBundleOutputPath(opts, bundleID)
	if err != nil {
		return nil, err
	}

	diskBytes := tarGzBytes
	if opts.EncryptAtRest {
		env := encryptedBundleEnvelope{
			Magic:    EncryptedBundleMagic,
			Version:  EvidenceFormatVersion,
			BundleID: bundleID,
			TargetID: targetID,
		}
		sealedCipher, encErr := opts.Vault.EncryptBlob(tarGzBytes, env.aadBytes())
		if encErr != nil {
			return nil, fmt.Errorf("forensics: encrypt evidence bundle with vault: %w", encErr)
		}
		env.Ciphertext = base64.StdEncoding.EncodeToString(sealedCipher)
		envJSON, encErr := json.MarshalIndent(env, "", "  ")
		if encErr != nil {
			return nil, encErr
		}
		diskBytes = append(envJSON, '\n')
	}

	if err := writeImmutableEvidenceFile(outPath, diskBytes); err != nil {
		return nil, err
	}

	var ledgerEntryPtr *security.LedgerEntry
	if opts.Ledger != nil {
		entry, lErr := opts.Ledger.Append(
			LedgerActionBundleSealed,
			actor,
			targetID,
			map[string]string{
				"bundle_id":         bundleID,
				"merkle_root":       merkleRoot,
				"manifest_sha256":   manifestSHA256,
				"ed25519_pubkey_fp": pubKeyFP,
				"signature_hex":     sigHex,
			},
		)
		if lErr != nil {
			return nil, fmt.Errorf("forensics: anchor bundle to security ledger: %w", lErr)
		}
		ledgerEntryPtr = &entry
	}

	return &SealedBundle{
		BundleID:          bundleID,
		TargetID:          targetID,
		BundlePath:        outPath,
		Encrypted:         opts.EncryptAtRest,
		MerkleRoot:        merkleRoot,
		ManifestSHA256:    manifestSHA256,
		SignatureHex:      sigHex,
		PublicKey:         pubKey,
		PubKeyFingerprint: pubKeyFP,
		Manifest:          manifest,
		Analysis:          analysis,
		LedgerEntry:       ledgerEntryPtr,
	}, nil
}

// VerifyEvidenceBundle verifies an evidence bundle's archive integrity (and AES-256-GCM decryption when `.enc`),
// Ed25519 signature over `manifest.json`, every archived artifact's byte size and SHA-256 hash,
// archive file completeness (no missing or unmanifested files), and the deterministic Merkle Root.
func VerifyEvidenceBundle(bundlePath string, pubKey ed25519.PublicKey, vault *security.Vault) (*VerificationReport, error) {
	return VerifyEvidenceBundleWithLedger(bundlePath, pubKey, vault, nil)
}

// VerifyEvidenceBundleWithLedger performs full cryptographic verification of bundlePath and, when ledger != nil,
// verifies the hash-chain audit ledger and confirms the matching `forensics.bundle_sealed` anchor entry.
func VerifyEvidenceBundleWithLedger(bundlePath string, pubKey ed25519.PublicKey, vault *security.Vault, ledger *security.Ledger) (*VerificationReport, error) {
	if strings.TrimSpace(bundlePath) == "" {
		return nil, errors.New("forensics: bundlePath cannot be empty")
	}
	rawDisk, err := os.ReadFile(bundlePath)
	if err != nil {
		return nil, err
	}

	tarGzBytes := rawDisk
	encrypted := false
	var expectedEnvBundleID string

	if isEncryptedEnvelopeBytes(rawDisk, bundlePath) {
		encrypted = true
		if vault == nil {
			return nil, ErrVaultRequired
		}
		var env encryptedBundleEnvelope
		if err := json.Unmarshal(rawDisk, &env); err != nil {
			return nil, fmt.Errorf("%w: malformed encrypted bundle envelope: %v", ErrBundleTampered, err)
		}
		if env.Magic != EncryptedBundleMagic || env.Version != EvidenceFormatVersion {
			return nil, fmt.Errorf("%w: unsupported encrypted bundle magic/version", ErrBundleTampered)
		}
		cipherBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(env.Ciphertext))
		if err != nil || len(cipherBytes) == 0 {
			return nil, fmt.Errorf("%w: invalid ciphertext encoding", ErrBundleTampered)
		}
		pt, err := vault.DecryptBlob(cipherBytes, env.aadBytes())
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBundleTampered, err)
		}
		tarGzBytes = pt
		expectedEnvBundleID = env.BundleID
	}

	resolvedPubKey, err := resolveVerifyPublicKey(pubKey, vault)
	if err != nil {
		return nil, err
	}

	archiveFiles, err := unpackVerifiedTarGz(tarGzBytes)
	if err != nil {
		return nil, err
	}

	manifestBytes, hasManifest := archiveFiles["manifest.json"]
	if !hasManifest {
		return nil, fmt.Errorf("%w: missing manifest.json", ErrBundleTampered)
	}
	sigRaw, hasSig := archiveFiles["manifest.sig"]
	if !hasSig {
		return nil, fmt.Errorf("%w: missing manifest.sig", ErrBundleTampered)
	}

	sigHex := strings.ToLower(strings.TrimSpace(string(sigRaw)))
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: malformed manifest.sig", ErrInvalidSignature)
	}
	if !ed25519.Verify(resolvedPubKey, manifestBytes, sigBytes) {
		return nil, ErrInvalidSignature
	}

	var manifest EvidenceManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, fmt.Errorf("%w: invalid manifest.json: %v", ErrBundleTampered, err)
	}
	if manifest.FormatVersion != EvidenceFormatVersion {
		return nil, fmt.Errorf("%w: unsupported manifest format_version %d", ErrBundleTampered, manifest.FormatVersion)
	}
	if expectedEnvBundleID != "" && manifest.BundleID != expectedEnvBundleID {
		return nil, fmt.Errorf("%w: envelope bundle_id %q does not match manifest bundle_id %q", ErrBundleTampered, expectedEnvBundleID, manifest.BundleID)
	}

	expectedPubFP := PubKeyFingerprint(resolvedPubKey)
	if !strings.EqualFold(manifest.Ed25519PubKeyFP, expectedPubFP) {
		return nil, fmt.Errorf("%w: manifest pubkey fingerprint %s does not match verifying key %s", ErrInvalidSignature, manifest.Ed25519PubKeyFP, expectedPubFP)
	}

	// Verify required core DFIR artifacts are declared in manifest.Files.
	declaredSet := make(map[string]ManifestFileEntry, len(manifest.Files))
	for i, entry := range manifest.Files {
		if entry.Path == "" || entry.Path == "manifest.json" || entry.Path == "manifest.sig" {
			return nil, fmt.Errorf("%w: invalid file path %q in manifest", ErrBundleTampered, entry.Path)
		}
		if i > 0 && manifest.Files[i-1].Path >= entry.Path {
			return nil, fmt.Errorf("%w: manifest files are not strictly sorted/unique at %q", ErrBundleTampered, entry.Path)
		}
		declaredSet[entry.Path] = entry
	}
	for _, reqFile := range []string{"snapshot.json", "timeline.json", "stix21.json"} {
		if _, ok := declaredSet[reqFile]; !ok {
			return nil, fmt.Errorf("%w: required artifact %q absent from manifest", ErrBundleTampered, reqFile)
		}
	}

	// Verify every manifested file exists with exact size and SHA-256.
	for _, entry := range manifest.Files {
		content, exists := archiveFiles[entry.Path]
		if !exists {
			return nil, fmt.Errorf("%w: missing manifested artifact %q", ErrBundleTampered, entry.Path)
		}
		if int64(len(content)) != entry.SizeBytes {
			return nil, fmt.Errorf("%w: byte size mismatch for %q (got %d, want %d)", ErrBundleTampered, entry.Path, len(content), entry.SizeBytes)
		}
		actualHash := sha256HexBytes(content)
		if !strings.EqualFold(actualHash, entry.SHA256) {
			return nil, fmt.Errorf("%w: sha256 mismatch for %q (got %s, want %s)", ErrBundleTampered, entry.Path, actualHash, entry.SHA256)
		}
	}

	// Verify zero extra unmanifested files exist inside the tar archive.
	for archPath := range archiveFiles {
		if archPath == "manifest.json" || archPath == "manifest.sig" {
			continue
		}
		if _, declared := declaredSet[archPath]; !declared {
			return nil, fmt.Errorf("%w: unexpected unmanifested file %q in archive", ErrBundleTampered, archPath)
		}
	}

	// Verify deterministic Merkle Root over all verified artifact entries.
	computedMerkle := ComputeMerkleRoot(manifest.Files)
	if !strings.EqualFold(computedMerkle, manifest.MerkleRoot) {
		return nil, fmt.Errorf("%w: merkle root mismatch (got %s, want %s)", ErrBundleTampered, computedMerkle, manifest.MerkleRoot)
	}

	report := &VerificationReport{
		Valid:             true,
		BundlePath:        bundlePath,
		Encrypted:         encrypted,
		BundleID:          manifest.BundleID,
		TargetID:          manifest.TargetID,
		MerkleRoot:        computedMerkle,
		ManifestSHA256:    sha256HexBytes(manifestBytes),
		SignatureHex:      sigHex,
		PubKeyFingerprint: expectedPubFP,
		VerifiedFiles:     len(manifest.Files),
		Manifest:          manifest,
	}

	if ledger != nil {
		if err := report.VerifyLedger(ledger); err != nil {
			return nil, err
		}
	}

	return report, nil
}

// VerifyLedger checks the full hash-chain integrity of ledger and verifies that this bundle's
// `bundle_id`, `merkle_root`, `manifest_sha256`, `ed25519_pubkey_fp`, and `signature_hex` are anchored.
func (r *VerificationReport) VerifyLedger(ledger *security.Ledger) error {
	if r == nil {
		return errors.New("forensics: nil verification report")
	}
	if ledger == nil {
		return errors.New("forensics: nil security ledger")
	}
	entries, err := ledger.List()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Action != LedgerActionBundleSealed || len(entry.Details) == 0 {
			continue
		}
		if entry.Details["bundle_id"] != r.BundleID {
			continue
		}
		if !strings.EqualFold(entry.Details["merkle_root"], r.MerkleRoot) ||
			!strings.EqualFold(entry.Details["manifest_sha256"], r.ManifestSHA256) ||
			!strings.EqualFold(entry.Details["ed25519_pubkey_fp"], r.PubKeyFingerprint) ||
			!strings.EqualFold(entry.Details["signature_hex"], r.SignatureHex) {
			return fmt.Errorf("%w: ledger anchor cryptographic fields mismatch for bundle %s", ErrLedgerAnchorMissing, r.BundleID)
		}
		r.LedgerVerified = true
		r.LedgerSeq = entry.Seq
		r.LedgerEntryHash = entry.Hash
		return nil
	}
	return fmt.Errorf("%w: bundle %s not anchored in ledger", ErrLedgerAnchorMissing, r.BundleID)
}

func buildDeterministicTarGz(sortedPaths []string, payloadFiles map[string][]byte, manifestBytes, sigBytes []byte, modTime time.Time) ([]byte, error) {
	if modTime.IsZero() {
		modTime = time.Unix(0, 0).UTC()
	}
	modTime = modTime.UTC().Truncate(time.Second)

	var buf bytes.Buffer
	gzw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	gzw.ModTime = modTime

	tw := tar.NewWriter(gzw)
	writeEntry := func(relPath string, data []byte) error {
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     relPath,
			Size:     int64(len(data)),
			Mode:     0o444,
			ModTime:  modTime,
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	for _, p := range sortedPaths {
		if err := writeEntry(p, payloadFiles[p]); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			return nil, err
		}
	}
	if err := writeEntry("manifest.json", manifestBytes); err != nil {
		_ = tw.Close()
		_ = gzw.Close()
		return nil, err
	}
	if err := writeEntry("manifest.sig", sigBytes); err != nil {
		_ = tw.Close()
		_ = gzw.Close()
		return nil, err
	}

	if err := tw.Close(); err != nil {
		_ = gzw.Close()
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func unpackVerifiedTarGz(tarGzBytes []byte) (map[string][]byte, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(tarGzBytes))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gzip header: %v", ErrBundleTampered, err)
	}
	tr := tar.NewReader(gzr)

	files := make(map[string][]byte)
	var totalRead int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = gzr.Close()
			return nil, fmt.Errorf("%w: corrupted tar stream: %v", ErrBundleTampered, err)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			_ = gzr.Close()
			return nil, fmt.Errorf("%w: forbidden tar entry type %v for %q", ErrBundleTampered, hdr.Typeflag, hdr.Name)
		}
		cleanName := path.Clean(hdr.Name)
		if cleanName == "." || cleanName == "/" ||
			strings.HasPrefix(hdr.Name, "/") ||
			strings.Contains(hdr.Name, `\`) ||
			strings.HasPrefix(cleanName, "../") ||
			cleanName == ".." ||
			cleanName != strings.TrimSuffix(hdr.Name, "/") {
			_ = gzr.Close()
			return nil, fmt.Errorf("%w: unsafe archive path %q", ErrBundleTampered, hdr.Name)
		}
		if _, dup := files[cleanName]; dup {
			_ = gzr.Close()
			return nil, fmt.Errorf("%w: duplicate tar entry %q", ErrBundleTampered, cleanName)
		}
		if hdr.Size < 0 || hdr.Size > maxSingleEntryBytes {
			_ = gzr.Close()
			return nil, fmt.Errorf("%w: invalid entry size %d for %q", ErrBundleTampered, hdr.Size, cleanName)
		}
		totalRead += hdr.Size
		if totalRead > maxTotalArchiveBytes {
			_ = gzr.Close()
			return nil, fmt.Errorf("%w: archive exceeds maximum safety budget", ErrBundleTampered)
		}

		data, err := io.ReadAll(io.LimitReader(tr, maxSingleEntryBytes+1))
		if err != nil {
			_ = gzr.Close()
			return nil, fmt.Errorf("%w: read entry %q: %v", ErrBundleTampered, cleanName, err)
		}
		if int64(len(data)) != hdr.Size {
			_ = gzr.Close()
			return nil, fmt.Errorf("%w: truncated tar entry %q", ErrBundleTampered, cleanName)
		}
		files[cleanName] = data
	}

	// Drain any trailing gzip stream bytes so gzip CRC32 & ISIZE trailer check runs cleanly.
	_, _ = io.Copy(io.Discard, io.LimitReader(gzr, 1024))
	if err := gzr.Close(); err != nil {
		return nil, fmt.Errorf("%w: gzip checksum verification failed: %v", ErrBundleTampered, err)
	}
	return files, nil
}

func resolveBundleOutputPath(opts BundleOptions, bundleID string) (string, error) {
	if p := strings.TrimSpace(opts.OutputPath); p != "" {
		if opts.EncryptAtRest && !strings.HasSuffix(p, ".enc") {
			p += ".enc"
		}
		return p, nil
	}
	dir := strings.TrimSpace(opts.OutputDir)
	if dir == "" {
		return "", errors.New("forensics: either OutputDir or OutputPath is required in BundleOptions")
	}
	ext := ".kyuu-evidence.tar.gz"
	if opts.EncryptAtRest {
		ext = ".kyuu-evidence.tar.gz.enc"
	}
	safeID := sanitizeSectionFilename(bundleID)
	if safeID == "" {
		safeID = "evidence"
	}
	return filepath.Join(dir, safeID+ext), nil
}

func writeImmutableEvidenceFile(destPath string, content []byte) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".kyuu-evidence-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	// Seal file read-only (0400) before atomic rename so evidence bag is immutable at rest.
	if err := tmp.Chmod(0o400); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func isEncryptedEnvelopeBytes(raw []byte, filePath string) bool {
	trimmed := bytes.TrimSpace(raw)
	if bytes.HasPrefix(trimmed, []byte("{")) && bytes.Contains(trimmed, []byte(EncryptedBundleMagic)) {
		return true
	}
	return strings.HasSuffix(strings.ToLower(filePath), ".enc") && !(len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b)
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sanitizeSectionFilename(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		}
	}
	return b.String()
}

func newRandomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
