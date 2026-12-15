package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/ice"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/pqarchive"
)

const (
	iceEvidenceDirName      = "ice-evidence"
	iceEvidenceIndexName    = "index.json"
	iceEvidenceMaxIndex     = 200
	iceRequirePQEvidenceVar = "LIMINWALL_ICE_REQUIRE_PQ_EVIDENCE"
	keyDirPQPubKeyFilename  = "archive-pq.pub.pem"
)

var iceEvidenceMu sync.Mutex

// ICEEvidenceRecord is one preserved forensic evidence snapshot produced
// automatically on LEVEL 4 BLACK ICE or LEVEL 5 ABSOLUTE ICE (RFC 0009 Phase 2).
type ICEEvidenceRecord struct {
	Filename  string `json:"filename"`
	Timestamp string `json:"timestamp"`
	Trigger   string `json:"trigger"` // "BLACK_ICE" or "ABSOLUTE_ICE"
	Scope     string `json:"scope"`   // "task" or "system"
	Target    string `json:"target,omitempty"`
	Reason    string `json:"reason"`
	SHA256    string `json:"sha256"`
	Encrypted bool   `json:"encrypted"`
	PQSuite   string `json:"pq_suite,omitempty"`
	SizeBytes int64  `json:"size_bytes"`
}

type iceEvidenceBundle struct {
	SchemaVersion string       `json:"schema_version"`
	GeneratedAt   string       `json:"generated_at"`
	BuildVersion  string       `json:"build_version"`
	Trigger       string       `json:"trigger"`
	Scope         string       `json:"scope"`
	Target        string       `json:"target,omitempty"`
	Reason        string       `json:"reason"`
	Snapshot      ice.Snapshot `json:"snapshot"`
}

func (s *Server) iceEvidenceDir() string {
	if strings.TrimSpace(s.keyDir) == "" {
		return ""
	}
	return filepath.Join(s.keyDir, iceEvidenceDirName)
}

func sanitizeEvidenceToken(in string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(in)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if b.Len() > 0 {
			b.WriteByte('_')
		}
		if b.Len() >= 32 {
			break
		}
	}
	return strings.Trim(b.String(), "_")
}

func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".liminwall-ice-ev-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func iceRequirePQEvidence() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(iceRequirePQEvidenceVar))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// ValidateICEStartupConfig fails fast at server startup when strict PQ evidence
// mode (LIMINWALL_ICE_REQUIRE_PQ_EVIDENCE=1) is enabled without a valid recipient
// public key in LIMINWALL_ARCHIVE_PQ_PUBKEY or <keyDir>/archive-pq.pub.pem.
func ValidateICEStartupConfig(keyDir string) error {
	if !iceRequirePQEvidence() {
		return nil
	}
	probe := &Server{keyDir: keyDir}
	pub, src, err := probe.resolveICEPQPublicKey()
	if err != nil {
		return fmt.Errorf(locale.T("%s=1 が有効ですが、耐量子証拠公開鍵（%s）を読み込めません: %w"), iceRequirePQEvidenceVar, src, err)
	}
	if pub == nil {
		return fmt.Errorf(locale.T("%s=1 が有効ですが、耐量子証拠公開鍵が未設定です。%s を指定するか、%s に公開鍵を配置してください"),
			iceRequirePQEvidenceVar, archivePQPubKeyVar, filepath.Join(keyDir, keyDirPQPubKeyFilename))
	}
	return nil
}

// resolveICEPQPublicKey looks up a recipient post-quantum HPKE public key from
// (1) LIMINWALL_ARCHIVE_PQ_PUBKEY env var, or (2) <keyDir>/archive-pq.pub.pem.
// The server only ever reads the public key; the private key stays offline.
func (s *Server) resolveICEPQPublicKey() (pub *pqarchive.PublicKey, source string, err error) {
	if strings.TrimSpace(os.Getenv(archivePQPubKeyVar)) != "" {
		p, err := resolveArchivePQPublicKey("")
		return p, "env", err
	}
	if dir := strings.TrimSpace(s.keyDir); dir != "" {
		keyPath := filepath.Join(dir, keyDirPQPubKeyFilename)
		raw, rerr := os.ReadFile(keyPath)
		if rerr == nil {
			p, perr := pqarchive.ParsePublicKeyPEM(raw)
			if perr != nil {
				return nil, "keydir", fmt.Errorf(locale.T("%s の耐量子アーカイブ公開鍵の形式が正しくありません: %w"), keyPath, perr)
			}
			return p, "keydir", nil
		}
		if !os.IsNotExist(rerr) && rerr != fs.ErrNotExist {
			return nil, "keydir", fmt.Errorf(locale.T("%s を読めません: %w"), keyPath, rerr)
		}
	}
	return nil, "none", nil
}

// icePQEvidenceStatus reports post-quantum evidence encryption readiness,
// suite, key discovery source ("env", "keydir", or "none"), and strict mode.
func (s *Server) icePQEvidenceStatus() (configured bool, suite string, source string, required bool) {
	required = iceRequirePQEvidence()
	pub, src, err := s.resolveICEPQPublicKey()
	if err != nil || pub == nil {
		return false, "", src, required
	}
	return true, pub.Suite.String(), src, required
}

// preserveICEEvidence writes an immutable point-in-time snapshot of the ICE
// audit ledger and Liminal deception telemetry into <keyDir>/ice-evidence/
// (outside browsable dataDir). When LIMINWALL_ARCHIVE_PQ_PUBKEY or
// <keyDir>/archive-pq.pub.pem is available, the evidence bundle is encrypted
// immediately with hybrid post-quantum HPKE (pqarchive.EncryptStream).
// When LIMINWALL_ICE_REQUIRE_PQ_EVIDENCE=1 is set, plaintext fallback is refused
// (fail-closed) if no valid public key is available.
func (s *Server) preserveICEEvidence(level ice.Level, trigger, scope, target, reason string) (*ICEEvidenceRecord, error) {
	dir := s.iceEvidenceDir()
	if dir == "" || s.ice == nil {
		return nil, nil
	}
	now := time.Now().UTC()
	ts := now.Format(time.RFC3339Nano)
	bundle := iceEvidenceBundle{
		SchemaVersion: "liminwall-ice-evidence/v1",
		GeneratedAt:   ts,
		BuildVersion:  BuildVersion,
		Trigger:       trigger,
		Scope:         scope,
		Target:        target,
		Reason:        strings.TrimSpace(reason),
		Snapshot:      s.ice.Snapshot(),
	}
	rawJSON, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, err
	}

	payload := rawJSON
	encrypted := false
	pqSuite := ""
	ext := ".json"
	strictPQ := iceRequirePQEvidence()

	pub, src, perr := s.resolveICEPQPublicKey()
	if perr != nil {
		if strictPQ {
			detail := fmt.Sprintf("strict_pq_refused source=%s err=%v", src, perr)
			s.ice.RecordEvidencePreserved(level, scope, target, detail)
			return nil, fmt.Errorf("ice-evidence: %s=1 refuses plaintext fallback: %w", iceRequirePQEvidenceVar, perr)
		}
		log.Printf("[ice-evidence] PQ public key (%s) unusable; falling back to plaintext JSON: %v", src, perr)
	} else if pub != nil {
		var encBuf bytes.Buffer
		if eerr := pqarchive.EncryptStream(&encBuf, bytes.NewReader(rawJSON), pub, 0); eerr != nil {
			if strictPQ {
				detail := fmt.Sprintf("strict_pq_encrypt_failed err=%v", eerr)
				s.ice.RecordEvidencePreserved(level, scope, target, detail)
				return nil, fmt.Errorf("ice-evidence: %s=1 refuses plaintext fallback after encrypt error: %w", iceRequirePQEvidenceVar, eerr)
			}
			log.Printf("[ice-evidence] PQ encryption failed; falling back to plaintext JSON: %v", eerr)
		} else {
			payload = encBuf.Bytes()
			encrypted = true
			pqSuite = pub.Suite.String()
			ext = ".json.pq"
		}
	} else if strictPQ {
		detail := fmt.Sprintf("strict_pq_refused no_pubkey (%s or %s/%s)", archivePQPubKeyVar, s.keyDir, keyDirPQPubKeyFilename)
		s.ice.RecordEvidencePreserved(level, scope, target, detail)
		return nil, fmt.Errorf("ice-evidence: %s=1 requires a valid PQ public key (%s or %s)", iceRequirePQEvidenceVar, archivePQPubKeyVar, keyDirPQPubKeyFilename)
	}

	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	safeTrig := sanitizeEvidenceToken(trigger)
	if safeTrig == "" {
		safeTrig = "ice"
	}
	nameParts := []string{now.Format("20060102T150405.000000000Z"), safeTrig}
	if st := sanitizeEvidenceToken(target); st != "" {
		nameParts = append(nameParts, st)
	}
	filename := strings.Join(nameParts, "-") + ext

	fullPath := filepath.Join(dir, filename)
	if err := writeFileAtomic0600(fullPath, payload); err != nil {
		return nil, err
	}

	rec := ICEEvidenceRecord{
		Filename:  filename,
		Timestamp: ts,
		Trigger:   trigger,
		Scope:     scope,
		Target:    target,
		Reason:    strings.TrimSpace(reason),
		SHA256:    shaHex,
		Encrypted: encrypted,
		PQSuite:   pqSuite,
		SizeBytes: int64(len(payload)),
	}

	if err := appendICEEvidenceIndex(dir, rec); err != nil {
		log.Printf("[ice-evidence] index update warning for %s: %v", filename, err)
	}

	detail := fmt.Sprintf("file=%s sha256=%s encrypted=%t", filename, shaHex, encrypted)
	if pqSuite != "" {
		detail += " pq_suite=" + pqSuite
	}
	s.ice.RecordEvidencePreserved(level, scope, target, detail)
	return &rec, nil
}

func appendICEEvidenceIndex(dir string, rec ICEEvidenceRecord) error {
	iceEvidenceMu.Lock()
	defer iceEvidenceMu.Unlock()
	indexPath := filepath.Join(dir, iceEvidenceIndexName)
	var list []ICEEvidenceRecord
	if raw, err := os.ReadFile(indexPath); err == nil {
		_ = json.Unmarshal(raw, &list)
	}
	// Prepend newest first and cap to iceEvidenceMaxIndex.
	list = append([]ICEEvidenceRecord{rec}, list...)
	if len(list) > iceEvidenceMaxIndex {
		list = list[:iceEvidenceMaxIndex]
	}
	encoded, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic0600(indexPath, encoded)
}

func (s *Server) listICEEvidence() []ICEEvidenceRecord {
	dir := s.iceEvidenceDir()
	if dir == "" {
		return []ICEEvidenceRecord{}
	}
	iceEvidenceMu.Lock()
	raw, err := os.ReadFile(filepath.Join(dir, iceEvidenceIndexName))
	iceEvidenceMu.Unlock()
	if err != nil {
		if !os.IsNotExist(err) && err != fs.ErrNotExist {
			log.Printf("[ice-evidence] read index warning: %v", err)
		}
		return []ICEEvidenceRecord{}
	}
	var list []ICEEvidenceRecord
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return []ICEEvidenceRecord{}
	}
	return list
}

// GET /api/ice/evidence — Admin endpoint listing automatically preserved
// forensic evidence snapshots (newest first) and post-quantum encryption readiness.
func (s *Server) iceEvidence(w http.ResponseWriter, r *http.Request) {
	if s.ice == nil {
		writeErr(w, 503, locale.T("ICE エンジンが初期化されていません"))
		return
	}
	pqReady, pqSuite, pqSource, pqRequired := s.icePQEvidenceStatus()
	records := s.listICEEvidence()
	writeJSON(w, http.StatusOK, map[string]any{
		"evidence_dir_configured": s.iceEvidenceDir() != "",
		"pq_pubkey_configured":    pqReady,
		"pq_suite":                pqSuite,
		"pq_source":               pqSource,
		"pq_required":             pqRequired,
		"count":                   len(records),
		"records":                 records,
	})
}
