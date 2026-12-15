// Package ice implements Liminwall ICE (Intrusion Countermeasures Electronics, RFC 0009):
// a deterministic, LLM-free active intrusion containment and ejection engine.
//
// Defense levels:
//   - LEVEL 1 WHITE ICE:    detect & hash-chain suspicious activity
//   - LEVEL 2 BLUE ICE:     enforce operation refusal
//   - LEVEL 3 RED ICE:      credential kill (JWT jti revocation) + live stream ejection + anti-reentry
//   - LEVEL 4 BLACK ICE:    task force-stop & persistent quarantine (linked with RFC 0005)
//   - LEVEL 5 ABSOLUTE ICE: persistent system-wide emergency lockdown + human/CLI recovery
//
// All persistent state (ice-lockdown.json, ice-revoked.json) lives in keyDir
// outside the browsable workspace and fails closed if corrupted or unreadable.
package ice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Level represents the 5-tier Liminwall ICE defense posture.
type Level int

const (
	LevelNormal   Level = 0
	LevelWhite    Level = 1
	LevelBlue     Level = 2
	LevelRed      Level = 3
	LevelBlack    Level = 4
	LevelAbsolute Level = 5
)

// String returns the canonical Liminwall ICE level label.
func (l Level) String() string {
	switch l {
	case LevelWhite:
		return "WHITE_ICE"
	case LevelBlue:
		return "BLUE_ICE"
	case LevelRed:
		return "RED_ICE"
	case LevelBlack:
		return "BLACK_ICE"
	case LevelAbsolute:
		return "ABSOLUTE_ICE"
	default:
		return "NORMAL"
	}
}

// Severity classifies an incoming security signal for deterministic level mapping.
type Severity string

const (
	SeverityLow       Severity = "low"
	SeverityMedium    Severity = "medium"
	SeverityHigh      Severity = "high"
	SeverityCritical  Severity = "critical"
	SeverityEmergency Severity = "emergency"
)

// LevelForSeverity maps a signal severity deterministically to an ICE defense level.
func LevelForSeverity(s Severity) Level {
	switch s {
	case SeverityLow:
		return LevelWhite
	case SeverityMedium:
		return LevelBlue
	case SeverityHigh:
		return LevelRed
	case SeverityCritical:
		return LevelBlack
	case SeverityEmergency:
		return LevelAbsolute
	default:
		return LevelWhite
	}
}

const (
	lockdownFilename = "ice-lockdown.json"
	revokedFilename  = "ice-revoked.json"
	defaultMaxEvents = 500
	genesisHash      = "0000000000000000000000000000000000000000000000000000000000000000"

	// LockMirrorFileVar optionally points to a second lockdown marker file
	// outside keyDir (for example, a dedicated directory mounted read-only into
	// the runner container at /run/liminwall-ice/ice-lockdown.json) so the runner
	// enforces ABSOLUTE ICE with a zero-millisecond window across restarts
	// without ever gaining access to keyDir or jwt.key.
	LockMirrorFileVar = "LIMINWALL_ICE_LOCK_MIRROR"
)

var (
	// ErrSessionEjected is the context cancellation cause passed to active HTTP/SSE
	// streams when RED ICE revokes their session JTI.
	ErrSessionEjected = errors.New("ice: session ejected by RED ICE")
	// ErrAbsoluteLockdown is the context cancellation cause passed to active streams
	// when ABSOLUTE ICE locks down the system.
	ErrAbsoluteLockdown = errors.New("ice: system locked down by ABSOLUTE ICE")
	// ErrChainTampered reports a broken SHA-256 hash chain in recorded ICE events.
	ErrChainTampered = errors.New("ice: audit event hash chain mismatch")
)

// Event is one immutable, SHA-256 hash-chained record in the ICE audit ledger.
type Event struct {
	Seq      uint64 `json:"seq"`
	Time     string `json:"time"` // RFC3339Nano UTC
	Level    Level  `json:"level"`
	LevelTag string `json:"level_tag"`
	Action   string `json:"action"`
	Scope    string `json:"scope"` // "session", "task", "system"
	Target   string `json:"target,omitempty"`
	Reason   string `json:"reason"`
	Actor    string `json:"actor"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

func computeEventHash(e Event) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|%d|%s|%s|%s|%s|%s|%s|%s",
		e.Seq, e.Time, int(e.Level), e.LevelTag, e.Action, e.Scope, e.Target, e.Reason, e.Actor, e.PrevHash)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyChain validates the SHA-256 hash chain over a contiguous slice of events.
func VerifyChain(events []Event) error {
	for i, e := range events {
		want := computeEventHash(e)
		if e.Hash != want {
			return fmt.Errorf("%w: seq %d hash mismatch", ErrChainTampered, e.Seq)
		}
		if i == 0 {
			if e.Seq == 1 && e.PrevHash != genesisHash {
				return fmt.Errorf("%w: seq 1 prev_hash mismatch", ErrChainTampered)
			}
			continue
		}
		if e.Seq != events[i-1].Seq+1 || e.PrevHash != events[i-1].Hash {
			return fmt.Errorf("%w: link broken between seq %d and %d", ErrChainTampered, events[i-1].Seq, e.Seq)
		}
	}
	return nil
}

// LockdownInfo describes persistent LEVEL 5 ABSOLUTE ICE state.
type LockdownInfo struct {
	Active    bool   `json:"active"`
	Reason    string `json:"reason,omitempty"`
	Actor     string `json:"actor,omitempty"`
	LockedAt  string `json:"locked_at,omitempty"`
	EventHash string `json:"event_hash,omitempty"`
	FailClose bool   `json:"fail_closed,omitempty"`
}

// RevokedSession records a revoked JWT ID (jti) for RED ICE anti-reentry.
type RevokedSession struct {
	JTI       string    `json:"jti"`
	Reason    string    `json:"reason"`
	Actor     string    `json:"actor"`
	RevokedAt time.Time `json:"revoked_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Snapshot is the read-only status summary returned by GET /api/ice/status.
type Snapshot struct {
	Level               Level            `json:"level"`
	LevelTag            string           `json:"level_tag"`
	Lockdown            LockdownInfo     `json:"lockdown"`
	RevokedSessionCount int              `json:"revoked_session_count"`
	RevokedSessions     []RevokedSession `json:"revoked_sessions"`
	ActiveStreamCount   int              `json:"active_stream_count"`
	Liminal             *LiminalStats    `json:"liminal,omitempty"`
	ChainValid          bool             `json:"chain_valid"`
	RecentEvents        []Event          `json:"recent_events"`
}

// Engine is the deterministic Liminwall ICE state machine.
type Engine struct {
	mu           sync.Mutex
	stateDir     string
	now          func() time.Time
	maxEvents    int
	onLockdown   func(reason string)
	liminal      *Liminal
	lockdown     LockdownInfo
	revoked      map[string]RevokedSession
	streams      map[string]map[uint64]context.CancelCauseFunc // jti -> streamID -> cancel
	nextStreamID uint64
	events       []Event
	nextSeq      uint64
	lastHash     string
}

// New constructs an ICE Engine backed by stateDir (typically keyDir, outside the
// browsable dataDir). If stateDir is empty, persistence is disabled (memory-only
// mode for tests). If persistent state files exist on disk but cannot be parsed,
// New fails closed into LEVEL 5 ABSOLUTE ICE lockdown.
func New(stateDir string, now func() time.Time) *Engine {
	if now == nil {
		now = time.Now
	}
	e := &Engine{
		stateDir:  stateDir,
		now:       now,
		maxEvents: defaultMaxEvents,
		revoked:   map[string]RevokedSession{},
		streams:   map[string]map[uint64]context.CancelCauseFunc{},
		lastHash:  genesisHash,
	}
	e.loadPersistentState()
	return e
}

// SetLiminal attaches the Liminal decoy/canary/corridor subsystem to e.
func (e *Engine) SetLiminal(l *Liminal) {
	e.mu.Lock()
	e.liminal = l
	e.mu.Unlock()
}

// Liminal returns the attached Liminal subsystem (may be nil if not configured).
func (e *Engine) Liminal() *Liminal {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.liminal
}

// SetOnLockdown registers a callback invoked whenever LEVEL 5 ABSOLUTE ICE is triggered
// (e.g., to pause all running tasks immediately).
func (e *Engine) SetOnLockdown(fn func(reason string)) {
	e.mu.Lock()
	e.onLockdown = fn
	e.mu.Unlock()
}

func (e *Engine) loadPersistentState() {
	if e.stateDir == "" {
		return
	}
	// Load persistent ABSOLUTE ICE lockdown marker (fail-closed if unreadable/corrupt).
	info, exists, err := readLockdownFile(e.stateDir)
	if err != nil {
		e.lockdown = LockdownInfo{
			Active:    true,
			Reason:    fmt.Sprintf("lockdown state unreadable (fail-closed): %v", err),
			Actor:     "system",
			LockedAt:  e.now().UTC().Format(time.RFC3339Nano),
			FailClose: true,
		}
		e.appendEventLocked(LevelAbsolute, "lockdown_fail_closed", "system", "", e.lockdown.Reason, "system")
	} else if exists && info.Active {
		e.lockdown = info
	}
	if e.lockdown.Active {
		_ = writeLockMirrorFile(e.lockdown)
	} else {
		_ = removeLockMirrorFile()
	}

	// Load persistent RED ICE revoked session list (fail-closed into lockdown if corrupt).
	revPath := filepath.Join(e.stateDir, revokedFilename)
	data, err := os.ReadFile(revPath)
	if err == nil {
		var list []RevokedSession
		if jerr := json.Unmarshal(data, &list); jerr != nil {
			if !e.lockdown.Active {
				e.lockdown = LockdownInfo{
					Active:    true,
					Reason:    fmt.Sprintf("revoked session ledger unreadable (fail-closed): %v", jerr),
					Actor:     "system",
					LockedAt:  e.now().UTC().Format(time.RFC3339Nano),
					FailClose: true,
				}
			}
			e.appendEventLocked(LevelAbsolute, "revocation_ledger_corrupt", "system", "", e.lockdown.Reason, "system")
			return
		}
		now := e.now().UTC()
		for _, item := range list {
			if item.JTI == "" {
				continue
			}
			if !item.ExpiresAt.IsZero() && now.After(item.ExpiresAt) {
				continue
			}
			e.revoked[item.JTI] = item
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		if !e.lockdown.Active {
			e.lockdown = LockdownInfo{
				Active:    true,
				Reason:    fmt.Sprintf("revoked session ledger unreadable (fail-closed): %v", err),
				Actor:     "system",
				LockedAt:  e.now().UTC().Format(time.RFC3339Nano),
				FailClose: true,
			}
		}
		e.appendEventLocked(LevelAbsolute, "revocation_ledger_unreadable", "system", "", e.lockdown.Reason, "system")
	}
}

func (e *Engine) appendEventLocked(level Level, action, scope, target, reason, actor string) Event {
	e.nextSeq++
	if actor == "" {
		actor = "system"
	}
	ev := Event{
		Seq:      e.nextSeq,
		Time:     e.now().UTC().Format(time.RFC3339Nano),
		Level:    level,
		LevelTag: level.String(),
		Action:   action,
		Scope:    scope,
		Target:   target,
		Reason:   strings.TrimSpace(reason),
		Actor:    actor,
		PrevHash: e.lastHash,
	}
	ev.Hash = computeEventHash(ev)
	e.lastHash = ev.Hash
	e.events = append(e.events, ev)
	if len(e.events) > e.maxEvents {
		e.events = append([]Event(nil), e.events[len(e.events)-e.maxEvents:]...)
	}
	return ev
}

// RecordSignal logs a deterministic security signal (WHITE/BLUE/etc.) into the
// hash-chained ICE audit ledger and returns the mapped ICE level and event.
func (e *Engine) RecordSignal(sev Severity, action, scope, target, reason, actor string) (Level, Event) {
	lvl := LevelForSeverity(sev)
	e.mu.Lock()
	defer e.mu.Unlock()
	ev := e.appendEventLocked(lvl, action, scope, target, reason, actor)
	return lvl, ev
}

// RecordTaskBlackICE records a LEVEL 4 BLACK ICE task quarantine event (RFC 0005 link).
func (e *Engine) RecordTaskBlackICE(taskID, reason, actor string) Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.appendEventLocked(LevelBlack, "task_quarantined", "task", taskID, reason, actor)
}

// RecordEvidencePreserved appends a hash-chained evidence snapshot event at the
// triggering ICE defense level so posture reporting does not downgrade.
func (e *Engine) RecordEvidencePreserved(level Level, scope, target, detail string) Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.appendEventLocked(level, "evidence_preserved", scope, target, detail, "ice-evidence")
}

// AttachSessionStream registers a live request or SSE stream cancellation handle
// under session jti. If jti is already revoked by RED ICE, it returns (nil, false)
// immediately so a revoked credential can never attach a new stream.
func (e *Engine) AttachSessionStream(jti string, cancel context.CancelCauseFunc) (detach func(), allowed bool) {
	if jti == "" || cancel == nil {
		return func() {}, true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pruneExpiredRevocationsLocked()
	if _, revoked := e.revoked[jti]; revoked {
		return nil, false
	}
	e.nextStreamID++
	id := e.nextStreamID
	m := e.streams[jti]
	if m == nil {
		m = map[uint64]context.CancelCauseFunc{}
		e.streams[jti] = m
	}
	m[id] = cancel
	return func() {
		e.mu.Lock()
		if cur := e.streams[jti]; cur != nil {
			delete(cur, id)
			if len(cur) == 0 {
				delete(e.streams, jti)
			}
		}
		e.mu.Unlock()
	}, true
}

// IsSessionRevoked reports whether jti has been killed by LEVEL 3 RED ICE.
func (e *Engine) IsSessionRevoked(jti string) bool {
	if jti == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pruneExpiredRevocationsLocked()
	_, ok := e.revoked[jti]
	return ok
}

// RevokeSession executes LEVEL 3 RED ICE (Credential Kill + Session Ejection + Anti-Reentry):
// it persists jti to the revocation ledger and immediately cancels all live streams
// attached to that jti.
func (e *Engine) RevokeSession(jti, reason, actor string, expiresAt time.Time) (int, error) {
	jti = strings.TrimSpace(jti)
	if jti == "" {
		return 0, errors.New("ice: jti is required")
	}
	if reason == "" {
		reason = "revoked by RED ICE"
	}
	e.mu.Lock()
	now := e.now().UTC()
	if expiresAt.IsZero() {
		expiresAt = now.Add(7 * 24 * time.Hour)
	}
	e.revoked[jti] = RevokedSession{
		JTI:       jti,
		Reason:    reason,
		Actor:     actor,
		RevokedAt: now,
		ExpiresAt: expiresAt.UTC(),
	}
	e.pruneExpiredRevocationsLocked()
	e.appendEventLocked(LevelRed, "session_revoked", "session", jti, reason, actor)
	persistErr := e.persistRevocationsLocked()
	cancels := e.detachSessionStreamsLocked(jti)
	e.mu.Unlock()

	for _, cancel := range cancels {
		cancel(ErrSessionEjected)
	}
	return len(cancels), persistErr
}

// IsLockedDown reports whether LEVEL 5 ABSOLUTE ICE emergency lockdown is active.
func (e *Engine) IsLockedDown() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lockdown.Active
}

// Lockdown activates LEVEL 5 ABSOLUTE ICE: writes the persistent lockdown marker
// atomically to disk, records a hash-chained event, ejects all active streams,
// and invokes the registered onLockdown callback (to halt all tasks).
func (e *Engine) Lockdown(reason, actor string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "manual emergency lockdown"
	}
	e.mu.Lock()
	ev := e.appendEventLocked(LevelAbsolute, "system_lockdown", "system", "", reason, actor)
	info := LockdownInfo{
		Active:    true,
		Reason:    reason,
		Actor:     actor,
		LockedAt:  ev.Time,
		EventHash: ev.Hash,
	}
	e.lockdown = info
	var persistErr error
	if e.stateDir != "" {
		persistErr = writeLockdownFile(e.stateDir, info)
	}
	cancels := e.detachAllStreamsLocked()
	cb := e.onLockdown
	e.mu.Unlock()

	for _, cancel := range cancels {
		cancel(ErrAbsoluteLockdown)
	}
	if cb != nil {
		cb(reason)
	}
	return persistErr
}

// Recover lifts LEVEL 5 ABSOLUTE ICE after explicit human administrator approval.
func (e *Engine) Recover(actor, reason string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "administrator approved recovery"
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stateDir != "" {
		if err := RemoveLockdownFile(e.stateDir); err != nil {
			return err
		}
	}
	e.lockdown = LockdownInfo{}
	e.appendEventLocked(LevelNormal, "system_recovered", "system", "", reason, actor)
	return nil
}

// Snapshot returns a thread-safe point-in-time status report of the ICE engine.
func (e *Engine) Snapshot() Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pruneExpiredRevocationsLocked()

	revList := make([]RevokedSession, 0, len(e.revoked))
	for _, r := range e.revoked {
		revList = append(revList, r)
	}
	sort.Slice(revList, func(i, j int) bool {
		return revList[i].RevokedAt.After(revList[j].RevokedAt)
	})

	streamCount := 0
	for _, m := range e.streams {
		streamCount += len(m)
	}

	events := append([]Event(nil), e.events...)
	lvl := LevelNormal
	if e.lockdown.Active {
		lvl = LevelAbsolute
	} else if len(events) > 0 {
		lvl = events[len(events)-1].Level
	} else if len(revList) > 0 {
		lvl = LevelRed
	}

	var limStats *LiminalStats
	if e.liminal != nil {
		st := e.liminal.Stats()
		limStats = &st
	}

	return Snapshot{
		Level:               lvl,
		LevelTag:            lvl.String(),
		Lockdown:            e.lockdown,
		RevokedSessionCount: len(revList),
		RevokedSessions:     revList,
		ActiveStreamCount:   streamCount,
		Liminal:             limStats,
		ChainValid:          VerifyChain(events) == nil,
		RecentEvents:        events,
	}
}

func (e *Engine) pruneExpiredRevocationsLocked() {
	now := e.now().UTC()
	for jti, r := range e.revoked {
		if !r.ExpiresAt.IsZero() && now.After(r.ExpiresAt) {
			delete(e.revoked, jti)
		}
	}
}

func (e *Engine) detachSessionStreamsLocked(jti string) []context.CancelCauseFunc {
	m := e.streams[jti]
	delete(e.streams, jti)
	out := make([]context.CancelCauseFunc, 0, len(m))
	for _, c := range m {
		out = append(out, c)
	}
	return out
}

func (e *Engine) detachAllStreamsLocked() []context.CancelCauseFunc {
	var out []context.CancelCauseFunc
	for jti, m := range e.streams {
		for _, c := range m {
			out = append(out, c)
		}
		delete(e.streams, jti)
	}
	return out
}

func (e *Engine) persistRevocationsLocked() error {
	if e.stateDir == "" {
		return nil
	}
	list := make([]RevokedSession, 0, len(e.revoked))
	for _, r := range e.revoked {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].JTI < list[j].JTI })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(e.stateDir, revokedFilename), raw, 0o600)
}

// ReadLockdownFile inspects the persistent ABSOLUTE ICE lockdown file in stateDir
// for offline CLI tools (`liminwall ice status`).
func ReadLockdownFile(stateDir string) (info LockdownInfo, exists bool, err error) {
	return readLockdownFile(stateDir)
}

// WriteLockdownFile writes a persistent ABSOLUTE ICE lockdown marker in stateDir
// for offline CLI tools (`liminwall ice lockdown`).
func WriteLockdownFile(stateDir, reason, actor string) error {
	if strings.TrimSpace(reason) == "" {
		reason = "cli emergency lockdown"
	}
	if strings.TrimSpace(actor) == "" {
		actor = "cli"
	}
	return writeLockdownFile(stateDir, LockdownInfo{
		Active:   true,
		Reason:   strings.TrimSpace(reason),
		Actor:    strings.TrimSpace(actor),
		LockedAt: time.Now().UTC().Format(time.RFC3339Nano),
	})
}

// RemoveLockdownFile removes the persistent ABSOLUTE ICE lockdown marker in stateDir
// (and any configured LockMirrorFileVar mirror) for offline CLI recovery (`liminwall ice recover -confirm`).
func RemoveLockdownFile(stateDir string) error {
	err := os.Remove(filepath.Join(stateDir, lockdownFilename))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return removeLockMirrorFile()
}

func lockMirrorPath() string {
	return strings.TrimSpace(os.Getenv(LockMirrorFileVar))
}

func writeLockMirrorFile(info LockdownInfo) error {
	mirror := lockMirrorPath()
	if mirror == "" {
		return nil
	}
	raw, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(mirror, raw, 0o600)
}

func removeLockMirrorFile() error {
	mirror := lockMirrorPath()
	if mirror == "" {
		return nil
	}
	err := os.Remove(mirror)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func readLockdownFile(stateDir string) (LockdownInfo, bool, error) {
	raw, err := os.ReadFile(filepath.Join(stateDir, lockdownFilename))
	if errors.Is(err, fs.ErrNotExist) {
		return LockdownInfo{}, false, nil
	}
	if err != nil {
		return LockdownInfo{}, true, err
	}
	var info LockdownInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return LockdownInfo{}, true, err
	}
	return info, true, nil
}

func writeLockdownFile(stateDir string, info LockdownInfo) error {
	raw, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(stateDir, lockdownFilename), raw, 0o600); err != nil {
		return err
	}
	return writeLockMirrorFile(info)
}

func writeFileAtomic(path string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".liminwall-ice-*")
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
	if err := tmp.Chmod(perm); err != nil {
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
