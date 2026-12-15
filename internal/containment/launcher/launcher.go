package launcher

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Package launcher implements the dedicated opt-in per-task runner container
// launcher (RFC 0004 / #245 Option 3).
//
// Security boundary:
//   - Only the launcher container holds /var/run/docker.sock, on the control
//     network (never reachable from sandbox).
//   - The server (liminwall) never receives docker.sock or DOCKER_HOST. It can only
//     call 3 fixed operations over HTTP: start, stop, and list task runners.
//   - Container creation uses a strict hardcoded allowlist template:
//     Privileged=false, CapDrop=["ALL"], no-new-privileges:true, ReadonlyRootfs=true,
//     NetworkMode=sandbox (internal:true), Memory/PidsLimit/tmpfs caps,
//     zero LIMINWALL_* env vars, per-task random relay token mounted :ro, and
//     ONLY that task's data/tasks/<id> folder mounted.

const (
	// AddrVar points liminwall at the opt-in launcher HTTP API (e.g. http://launcher:8792
	// or unix:///run/liminwall-launcher/launcher.sock). Empty disables per-task containers.
	AddrVar = "LIMINWALL_LAUNCHER_ADDR"

	// AuthTokenVar / AuthTokenFileVar carry the shared bearer secret between
	// liminwall and launcher on the control network.
	AuthTokenVar     = "LIMINWALL_LAUNCHER_TOKEN"
	AuthTokenFileVar = "LIMINWALL_LAUNCHER_TOKEN_FILE"

	LabelManaged = "liminwall.managed"
	LabelRole    = "liminwall.role"
	LabelTaskID  = "liminwall.task_id"
	RoleValue    = "task-runner"

	DefaultMaxContainers = 8
	HardMaxContainers    = 64
	DefaultMemoryBytes   = int64(1024 * 1024 * 1024) // 1 GiB per task runner
	DefaultPidsLimit     = int64(256)
	DefaultTmpfsSize     = "512m"
	DefaultRunnerPort    = 8790

	maxRequestBodyBytes = 4096
)

// Config defines the immutable, operator-configured allowlist for task runner
// containers created by the launcher. None of these fields may be overridden by
// HTTP callers.
type Config struct {
	Image            string
	SandboxNetwork   string
	HostDataDir      string // host path to data/ for Docker bind mounts
	ContainerDataDir string // path to data/ inside launcher for Lstat checks
	HostRuntimeDir   string // host path to per-task token files dir
	RuntimeDir       string // inside-launcher path to per-task token files dir
	HostSkillsDir    string // optional host path to skills/ (:ro)
	HostICELockDir   string // optional host path to .local-runtime/ice-lock (:ro)
	ProxyUpstream    string // e.g. liminwall:8788
	SocksUpstream    string // e.g. liminwall:8789
	RunnerUID        int
	RunnerGID        int
	MaxContainers    int
	MemoryBytes      int64
	PidsLimit        int64
	TmpfsSize        string
	Runtime          string // optional validated Docker runtime (e.g. runsc)
	AuthToken        string // required bearer token for HTTP requests
	RunnerPort       int
}

func (c *Config) normalize() error {
	c.Image = strings.TrimSpace(c.Image)
	c.SandboxNetwork = strings.TrimSpace(c.SandboxNetwork)
	c.HostDataDir = strings.TrimSpace(c.HostDataDir)
	c.ContainerDataDir = strings.TrimSpace(c.ContainerDataDir)
	c.HostRuntimeDir = strings.TrimSpace(c.HostRuntimeDir)
	c.RuntimeDir = strings.TrimSpace(c.RuntimeDir)
	c.HostSkillsDir = strings.TrimSpace(c.HostSkillsDir)
	c.HostICELockDir = strings.TrimSpace(c.HostICELockDir)
	c.ProxyUpstream = strings.TrimSpace(c.ProxyUpstream)
	c.SocksUpstream = strings.TrimSpace(c.SocksUpstream)
	c.Runtime = strings.TrimSpace(c.Runtime)
	c.AuthToken = strings.TrimSpace(c.AuthToken)

	if c.Image == "" {
		return errors.New("launcher: image is required")
	}
	if c.SandboxNetwork == "" {
		return errors.New("launcher: sandbox network is required")
	}
	if c.HostDataDir == "" || c.ContainerDataDir == "" {
		return errors.New("launcher: host-data and data directories are required")
	}
	if c.HostRuntimeDir == "" || c.RuntimeDir == "" {
		return errors.New("launcher: host-runtime and runtime directories are required")
	}
	if c.AuthToken == "" {
		return errors.New("launcher: auth token is required (refusing to fail open)")
	}
	if c.ProxyUpstream == "" {
		c.ProxyUpstream = "liminwall:8788"
	}
	if c.SocksUpstream == "" {
		c.SocksUpstream = "liminwall:8789"
	}
	if c.RunnerUID <= 0 {
		c.RunnerUID = 1000
	}
	if c.RunnerGID <= 0 {
		c.RunnerGID = 1000
	}
	if c.MaxContainers <= 0 {
		c.MaxContainers = DefaultMaxContainers
	}
	if c.MaxContainers > HardMaxContainers {
		c.MaxContainers = HardMaxContainers
	}
	if c.MemoryBytes <= 0 {
		c.MemoryBytes = DefaultMemoryBytes
	}
	if c.PidsLimit <= 0 {
		c.PidsLimit = DefaultPidsLimit
	}
	if c.TmpfsSize == "" {
		c.TmpfsSize = DefaultTmpfsSize
	}
	if !isSafeSizeToken(c.TmpfsSize) {
		return fmt.Errorf("launcher: invalid tmpfs size %q", c.TmpfsSize)
	}
	if c.Runtime != "" && !isSafeRuntimeName(c.Runtime) {
		return fmt.Errorf("launcher: invalid runtime name %q", c.Runtime)
	}
	if c.RunnerPort <= 0 {
		c.RunnerPort = DefaultRunnerPort
	}
	return nil
}

func isSafeSizeToken(s string) bool {
	if len(s) == 0 || len(s) > 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= '0' && ch <= '9') || ch == 'k' || ch == 'm' || ch == 'g' || ch == 'K' || ch == 'M' || ch == 'G') {
			return false
		}
	}
	return s[0] >= '0' && s[0] <= '9'
}

func isSafeRuntimeName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '/' || ch == '-'
		if !ok {
			return false
		}
	}
	return true
}

// ValidateTaskID accepts strictly positive base-10 integer IDs without leading
// zeros, path separators, or overflow.
func ValidateTaskID(raw string) (int64, error) {
	if len(raw) == 0 || len(raw) > 19 {
		return 0, errors.New("invalid task id")
	}
	if raw[0] < '1' || raw[0] > '9' {
		return 0, errors.New("invalid task id")
	}
	for i := 1; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, errors.New("invalid task id")
		}
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid task id")
	}
	return id, nil
}

// ContainerSpec is the allowlist-only payload sent to Docker's
// POST /containers/create endpoint.
type ContainerSpec struct {
	Image            string            `json:"Image"`
	User             string            `json:"User"`
	Entrypoint       []string          `json:"Entrypoint"`
	Cmd              []string          `json:"Cmd"`
	Env              []string          `json:"Env"`
	Labels           map[string]string `json:"Labels"`
	HostConfig       HostConfig        `json:"HostConfig"`
	NetworkingConfig NetworkingConfig  `json:"NetworkingConfig"`
}

type HostConfig struct {
	Init           bool              `json:"Init"`
	Privileged     bool              `json:"Privileged"`
	CapDrop        []string          `json:"CapDrop"`
	CapAdd         []string          `json:"CapAdd,omitempty"`
	SecurityOpt    []string          `json:"SecurityOpt"`
	ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
	NetworkMode    string            `json:"NetworkMode"`
	Memory         int64             `json:"Memory"`
	PidsLimit      int64             `json:"PidsLimit"`
	Tmpfs          map[string]string `json:"Tmpfs"`
	Binds          []string          `json:"Binds"`
	Runtime        string            `json:"Runtime,omitempty"`
}

type NetworkingConfig struct {
	EndpointsConfig map[string]EndpointConfig `json:"EndpointsConfig"`
}

type EndpointConfig struct{}

// ManagedContainer describes a container labelled as managed by this launcher.
type ManagedContainer struct {
	ID     string
	Name   string
	TaskID string
}

// DockerBackend abstracts the minimal 5 Docker Engine API operations required
// by the launcher.
type DockerBackend interface {
	CreateContainer(ctx context.Context, name string, spec ContainerSpec) (string, error)
	StartContainer(ctx context.Context, id string) error
	InspectContainerIP(ctx context.Context, id, network string) (string, error)
	RemoveContainer(ctx context.Context, id string) error
	ListManagedContainers(ctx context.Context) ([]ManagedContainer, error)
}

// Endpoint describes a running per-task runner container returned by Start.
type Endpoint struct {
	TaskID      string `json:"task_id"`
	ContainerID string `json:"container_id"`
	Addr        string `json:"addr"`
	Token       string `json:"token"`
}

// EndpointSummary is returned by List (never includes authentication tokens).
type EndpointSummary struct {
	TaskID      string `json:"task_id"`
	ContainerID string `json:"container_id"`
	Addr        string `json:"addr"`
}

type activeRunner struct {
	taskID      string
	containerID string
	addr        string
	token       string
	tokenPath   string
}

// Service owns the lifecycle of per-task runner containers.
type Service struct {
	cfg     Config
	backend DockerBackend

	mu        sync.Mutex
	active    map[string]*activeRunner
	reserved  map[string]bool        // in-flight StartTask slots counted against MaxContainers
	taskLocks map[string]*sync.Mutex // per-task serialization for StartTask / StopTask
}

var (
	ErrLimitReached = errors.New("launcher: maximum concurrent task runners reached")
	ErrSymlinkPath  = errors.New("launcher: task workspace path must not traverse symlinks")
)

// NewService validates cfg and creates a launcher Service backed by backend.
func NewService(cfg Config, backend DockerBackend) (*Service, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	if backend == nil {
		return nil, errors.New("launcher: docker backend is required")
	}
	return &Service{
		cfg:       cfg,
		backend:   backend,
		active:    make(map[string]*activeRunner),
		reserved:  make(map[string]bool),
		taskLocks: make(map[string]*sync.Mutex),
	}, nil
}

func (s *Service) taskLock(idStr string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.taskLocks[idStr]
	if m == nil {
		m = &sync.Mutex{}
		s.taskLocks[idStr] = m
	}
	return m
}

// CleanupOrphans force-removes any managed task-runner containers left over
// from a previous launcher process and clears stale per-task token files.
func (s *Service) CleanupOrphans(ctx context.Context) (int, error) {
	containers, err := s.backend.ListManagedContainers(ctx)
	if err != nil {
		return 0, fmt.Errorf("launcher: list managed containers: %w", err)
	}
	removed := 0
	for _, c := range containers {
		if err := s.backend.RemoveContainer(ctx, c.ID); err != nil {
			log.Printf("[launcher] orphan remove warning (%s, task=%s): %v", c.ID, c.TaskID, err)
			continue
		}
		removed++
	}
	if entries, err := os.ReadDir(s.cfg.RuntimeDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "task-") && strings.HasSuffix(e.Name(), ".token") {
				_ = os.Remove(filepath.Join(s.cfg.RuntimeDir, e.Name()))
			}
		}
	}
	s.mu.Lock()
	s.active = make(map[string]*activeRunner)
	s.mu.Unlock()
	return removed, nil
}

// BuildContainerSpec constructs the hardened, fixed-allowlist Docker container
// specification for a single numeric task ID.
func (s *Service) BuildContainerSpec(taskID int64) ContainerSpec {
	idStr := strconv.FormatInt(taskID, 10)
	hostJoin := func(base string, elems ...string) string {
		// Docker bind paths are POSIX paths on the Linux daemon host.
		parts := append([]string{strings.TrimRight(strings.ReplaceAll(base, "\\", "/"), "/")}, elems...)
		return strings.Join(parts, "/")
	}

	binds := []string{
		hostJoin(s.cfg.HostDataDir, "tasks", idStr) + ":/app/data/tasks/" + idStr,
		hostJoin(s.cfg.HostDataDir, "runner-ca") + ":/app/data/runner-ca:ro",
		hostJoin(s.cfg.HostDataDir, "cmd-output", "tasks", idStr) + ":/app/data/cmd-output/tasks/" + idStr + ":ro",
		hostJoin(s.cfg.HostRuntimeDir, "task-"+idStr+".token") + ":/run/liminwall-runner/token:ro",
	}
	if s.cfg.HostSkillsDir != "" {
		binds = append(binds, hostJoin(s.cfg.HostSkillsDir)+":/app/skills:ro")
	}
	if s.cfg.HostICELockDir != "" {
		binds = append(binds, hostJoin(s.cfg.HostICELockDir)+":/run/liminwall-ice:ro")
	}

	entrypoint := []string{
		"/app/liminwall", "runner",
		"-listen", fmt.Sprintf(":%d", s.cfg.RunnerPort),
		"-proxy", s.cfg.ProxyUpstream,
		"-socks", s.cfg.SocksUpstream,
		"-lockdown-file", "/run/liminwall-ice/ice-lockdown.json",
		"-reject-self-peer",
		"-token-file", "/run/liminwall-runner/token",
	}

	tmpfsOpt := "exec,mode=1777,size=" + s.cfg.TmpfsSize
	return ContainerSpec{
		Image:      s.cfg.Image,
		User:       fmt.Sprintf("%d:%d", s.cfg.RunnerUID, s.cfg.RunnerGID),
		Entrypoint: entrypoint,
		Cmd:        []string{},
		Env:        []string{},
		Labels: map[string]string{
			LabelManaged: "true",
			LabelRole:    RoleValue,
			LabelTaskID:  idStr,
		},
		HostConfig: HostConfig{
			Init:           true,
			Privileged:     false,
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			ReadonlyRootfs: true,
			NetworkMode:    s.cfg.SandboxNetwork,
			Memory:         s.cfg.MemoryBytes,
			PidsLimit:      s.cfg.PidsLimit,
			Tmpfs: map[string]string{
				"/tmp":            tmpfsOpt,
				"/home/liminwall": tmpfsOpt,
			},
			Binds:   binds,
			Runtime: s.cfg.Runtime,
		},
		NetworkingConfig: NetworkingConfig{
			EndpointsConfig: map[string]EndpointConfig{
				s.cfg.SandboxNetwork: {},
			},
		},
	}
}

type pinnedTaskDirs struct {
	dataDir    string
	tasksDir   string
	taskDir    string
	cmdOutRoot string
	cmdOutBase string
	cmdOutDir  string

	taskFile   *os.File
	cmdOutFile *os.File
	taskInfo   os.FileInfo
	cmdOutInfo os.FileInfo
}

func (p *pinnedTaskDirs) Close() {
	if p == nil {
		return
	}
	if p.taskFile != nil {
		_ = p.taskFile.Close()
		p.taskFile = nil
	}
	if p.cmdOutFile != nil {
		_ = p.cmdOutFile.Close()
		p.cmdOutFile = nil
	}
}

func checkRealDirNoSymlink(path string) (os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlinkPath
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("launcher: %s is not a directory", path)
	}
	return fi, nil
}

// VerifyUnchanged re-checks every bind-mounted path component after container
// start and asserts that both target directories still refer to the exact same
// filesystem identity (dev/inode) that was pinned before CreateContainer.
func (p *pinnedTaskDirs) VerifyUnchanged() error {
	for _, dir := range []string{p.dataDir, p.tasksDir, p.cmdOutRoot, p.cmdOutBase} {
		if _, err := checkRealDirNoSymlink(dir); err != nil {
			return err
		}
	}
	afterTask, err := checkRealDirNoSymlink(p.taskDir)
	if err != nil {
		return err
	}
	if !os.SameFile(p.taskInfo, afterTask) {
		return ErrSymlinkPath
	}
	afterCmdOut, err := checkRealDirNoSymlink(p.cmdOutDir)
	if err != nil {
		return err
	}
	if !os.SameFile(p.cmdOutInfo, afterCmdOut) {
		return ErrSymlinkPath
	}
	return nil
}

func verifyAndPinTaskDirs(containerDataDir, taskID string, uid, gid int) (*pinnedTaskDirs, error) {
	ensureDir := func(p string) error {
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			mkErr := os.Mkdir(p, 0o750)
			if mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				return mkErr
			}
			// In compose mode launcher runs as LIMINWALL_UID:LIMINWALL_GID so newly created
			// directories already match liminwall and the task runner. If invoked as root
			// directly and we created the directory, fchown via an O_NOFOLLOW fd so a
			// swapped symlink can never be retargeted.
			if mkErr == nil && os.Geteuid() == 0 && uid > 0 {
				f, _, openErr := openDirNoFollow(p)
				if openErr != nil {
					return openErr
				}
				if f != nil {
					chErr := f.Chown(uid, gid)
					_ = f.Close()
					if chErr != nil {
						return chErr
					}
				}
			}
		}
		_, err := checkRealDirNoSymlink(p)
		return err
	}
	if _, err := checkRealDirNoSymlink(containerDataDir); err != nil {
		return nil, err
	}
	tasksDir := filepath.Join(containerDataDir, "tasks")
	if err := ensureDir(tasksDir); err != nil {
		return nil, err
	}
	taskDir := filepath.Join(tasksDir, taskID)
	if err := ensureDir(taskDir); err != nil {
		return nil, err
	}
	// Also prepare per-task read-only cmd-output/tasks/<id> without traversing symlinks
	// so sibling tasks' and chat sessions' spilled tool outputs are never mounted.
	cmdOutRoot := filepath.Join(containerDataDir, "cmd-output")
	if err := ensureDir(cmdOutRoot); err != nil {
		return nil, err
	}
	cmdOutBase := filepath.Join(cmdOutRoot, "tasks")
	if err := ensureDir(cmdOutBase); err != nil {
		return nil, err
	}
	cmdOutDir := filepath.Join(cmdOutBase, taskID)
	if err := ensureDir(cmdOutDir); err != nil {
		return nil, err
	}

	taskFile, taskInfo, err := openDirNoFollow(taskDir)
	if err != nil {
		return nil, err
	}
	cmdOutFile, cmdOutInfo, err := openDirNoFollow(cmdOutDir)
	if err != nil {
		if taskFile != nil {
			_ = taskFile.Close()
		}
		return nil, err
	}
	return &pinnedTaskDirs{
		dataDir:    containerDataDir,
		tasksDir:   tasksDir,
		taskDir:    taskDir,
		cmdOutRoot: cmdOutRoot,
		cmdOutBase: cmdOutBase,
		cmdOutDir:  cmdOutDir,
		taskFile:   taskFile,
		cmdOutFile: cmdOutFile,
		taskInfo:   taskInfo,
		cmdOutInfo: cmdOutInfo,
	}, nil
}

func generateToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("launcher: generate relay token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// StartTask ensures a dedicated runner container exists for rawTaskID and
// returns its sandbox address and per-task relay token.
//
// Per-task operations are serialized via taskLock(idStr), and capacity slots
// are reserved atomically under s.mu before any container or token file is
// created, preventing concurrent-start token corruption, start/stop races, and
// MaxContainers cap overruns.
func (s *Service) StartTask(ctx context.Context, rawTaskID string) (Endpoint, error) {
	taskID, err := ValidateTaskID(rawTaskID)
	if err != nil {
		return Endpoint{}, err
	}
	idStr := strconv.FormatInt(taskID, 10)

	tmu := s.taskLock(idStr)
	tmu.Lock()
	defer tmu.Unlock()

	// Fast path + atomic capacity reservation under s.mu.
	s.mu.Lock()
	if cur, ok := s.active[idStr]; ok {
		ep := Endpoint{TaskID: cur.taskID, ContainerID: cur.containerID, Addr: cur.addr, Token: cur.token}
		s.mu.Unlock()
		return ep, nil
	}
	if len(s.active)+len(s.reserved) >= s.cfg.MaxContainers {
		s.mu.Unlock()
		return Endpoint{}, ErrLimitReached
	}
	s.reserved[idStr] = true
	s.mu.Unlock()

	promoted := false
	defer func() {
		if !promoted {
			s.mu.Lock()
			delete(s.reserved, idStr)
			s.mu.Unlock()
		}
	}()

	pinned, err := verifyAndPinTaskDirs(s.cfg.ContainerDataDir, idStr, s.cfg.RunnerUID, s.cfg.RunnerGID)
	if err != nil {
		return Endpoint{}, err
	}
	defer pinned.Close()
	if err := os.MkdirAll(s.cfg.RuntimeDir, 0o700); err != nil {
		return Endpoint{}, fmt.Errorf("launcher: runtime dir: %w", err)
	}
	token, err := generateToken()
	if err != nil {
		return Endpoint{}, err
	}
	tokenPath := filepath.Join(s.cfg.RuntimeDir, "task-"+idStr+".token")
	if fi, lerr := os.Lstat(tokenPath); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return Endpoint{}, ErrSymlinkPath
	}
	// Mode 0644 inside a 0700 host runtime dir so the non-root runner container
	// UID can read its bind-mounted single-file token without sharing it across tasks.
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o644); err != nil {
		return Endpoint{}, fmt.Errorf("launcher: write token file: %w", err)
	}
	cleanupToken := func() { _ = os.Remove(tokenPath) }

	spec := s.BuildContainerSpec(taskID)
	containerName := "liminwall-task-runner-" + idStr

	cid, err := s.backend.CreateContainer(ctx, containerName, spec)
	if err != nil {
		cleanupToken()
		return Endpoint{}, fmt.Errorf("launcher: create container: %w", err)
	}
	if err := s.backend.StartContainer(ctx, cid); err != nil {
		_ = s.backend.RemoveContainer(context.Background(), cid)
		cleanupToken()
		return Endpoint{}, fmt.Errorf("launcher: start container: %w", err)
	}
	// Re-verify that neither data/tasks/<id> nor data/cmd-output/tasks/<id> (nor
	// any parent component) was swapped to a symlink or another inode during the
	// create/start bind window before exposing the container endpoint.
	if err := pinned.VerifyUnchanged(); err != nil {
		_ = s.backend.RemoveContainer(context.Background(), cid)
		cleanupToken()
		return Endpoint{}, err
	}
	ip, err := s.backend.InspectContainerIP(ctx, cid, s.cfg.SandboxNetwork)
	if err != nil || strings.TrimSpace(ip) == "" {
		_ = s.backend.RemoveContainer(context.Background(), cid)
		cleanupToken()
		if err == nil {
			err = errors.New("container has no sandbox IP")
		}
		return Endpoint{}, fmt.Errorf("launcher: inspect container IP: %w", err)
	}
	addr := net.JoinHostPort(strings.TrimSpace(ip), strconv.Itoa(s.cfg.RunnerPort))

	s.mu.Lock()
	delete(s.reserved, idStr)
	s.active[idStr] = &activeRunner{
		taskID:      idStr,
		containerID: cid,
		addr:        addr,
		token:       token,
		tokenPath:   tokenPath,
	}
	promoted = true
	s.mu.Unlock()

	return Endpoint{TaskID: idStr, ContainerID: cid, Addr: addr, Token: token}, nil
}

// StopTask stops and removes the dedicated container and token file for
// rawTaskID. It is serialized with StartTask for the same task and keeps the
// entry in s.active if RemoveContainer fails so subsequent StopTask retries can
// complete removal without leaving a name-conflicting orphan container.
func (s *Service) StopTask(ctx context.Context, rawTaskID string) error {
	taskID, err := ValidateTaskID(rawTaskID)
	if err != nil {
		return err
	}
	idStr := strconv.FormatInt(taskID, 10)

	tmu := s.taskLock(idStr)
	tmu.Lock()
	defer tmu.Unlock()

	s.mu.Lock()
	cur := s.active[idStr]
	s.mu.Unlock()

	if cur != nil {
		if err := s.backend.RemoveContainer(ctx, cur.containerID); err != nil {
			// Keep cur in s.active and keep tokenPath intact until removal succeeds.
			return err
		}
		s.mu.Lock()
		delete(s.active, idStr)
		s.mu.Unlock()
		if cur.tokenPath != "" {
			_ = os.Remove(cur.tokenPath)
		}
		return nil
	}

	// Best-effort cleanup in case a managed container exists outside in-memory map.
	var removeErr error
	if list, err := s.backend.ListManagedContainers(ctx); err == nil {
		for _, c := range list {
			if c.TaskID == idStr {
				if rerr := s.backend.RemoveContainer(ctx, c.ID); rerr != nil && removeErr == nil {
					removeErr = rerr
				}
			}
		}
	}
	if removeErr == nil {
		_ = os.Remove(filepath.Join(s.cfg.RuntimeDir, "task-"+idStr+".token"))
	}
	return removeErr
}

// ListTasks returns currently tracked task runner containers without tokens.
func (s *Service) ListTasks() []EndpointSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]EndpointSummary, 0, len(s.active))
	for _, r := range s.active {
		out = append(out, EndpointSummary{
			TaskID:      r.taskID,
			ContainerID: r.containerID,
			Addr:        r.addr,
		})
	}
	return out
}

// NewHandler builds the strictly scoped HTTP handler exposing ONLY:
//   - GET  /healthz
//   - GET  /v1/tasks
//   - POST /v1/tasks/{id}/start
//   - POST /v1/tasks/{id}/stop
func (s *Service) NewHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("/v1/tasks", s.withAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"tasks": s.ListTasks()})
	}))
	mux.HandleFunc("/v1/tasks/", s.withAuth(s.handleTaskAction))
	return mux
}

func (s *Service) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.AuthToken == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if got == r.Header.Get("Authorization") || subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.AuthToken)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (s *Service) handleTaskAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v1/tasks/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	rawID, action := parts[0], parts[1]
	if _, err := ValidateTaskID(rawID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid task id"})
		return
	}

	// Reject unknown JSON fields or oversized payloads strictly.
	if err := decodeEmptyStrictJSON(w, r); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	switch action {
	case "start":
		ep, err := s.StartTask(ctx, rawID)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, ErrLimitReached) {
				status = http.StatusTooManyRequests
			} else if errors.Is(err, ErrSymlinkPath) {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, ep)
	case "stop":
		if err := s.StopTask(ctx, rawID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"stopped": rawID})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func decodeEmptyStrictJSON(w http.ResponseWriter, r *http.Request) error {
	if r.Body == nil {
		return nil
	}
	limited := http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return errors.New("request body too large or unreadable")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var payload struct{}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing data in request body")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
