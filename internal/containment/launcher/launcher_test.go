package launcher

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

type fakeDockerBackend struct {
	mu          sync.Mutex
	nextSeq     int
	created     map[string]ContainerSpec
	started     map[string]bool
	removed     []string
	managed     []ManagedContainer
	createErr   error
	inspectErr  error
	removeErr   error
	createHook  func(name string)
	createCount int
}

func newFakeDocker() *fakeDockerBackend {
	return &fakeDockerBackend{
		created: make(map[string]ContainerSpec),
		started: make(map[string]bool),
	}
}

func (f *fakeDockerBackend) CreateContainer(_ context.Context, name string, spec ContainerSpec) (string, error) {
	f.mu.Lock()
	hook := f.createHook
	f.mu.Unlock()
	if hook != nil {
		hook(name)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return "", f.createErr
	}
	f.nextSeq++
	f.createCount++
	id := fmt.Sprintf("cid-%d-%s", f.nextSeq, name)
	f.created[id] = spec
	f.managed = append(f.managed, ManagedContainer{ID: id, Name: name, TaskID: spec.Labels[LabelTaskID]})
	return id, nil
}

func (f *fakeDockerBackend) StartContainer(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started[id] = true
	return nil
}

func (f *fakeDockerBackend) InspectContainerIP(_ context.Context, id, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.inspectErr != nil {
		return "", f.inspectErr
	}
	return fmt.Sprintf("172.31.255.%d", 10+f.nextSeq), nil
}

func (f *fakeDockerBackend) RemoveContainer(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.removeErr != nil {
		return f.removeErr
	}
	f.removed = append(f.removed, id)
	var kept []ManagedContainer
	for _, m := range f.managed {
		if m.ID != id {
			kept = append(kept, m)
		}
	}
	f.managed = kept
	return nil
}

func (f *fakeDockerBackend) ListManagedContainers(_ context.Context) ([]ManagedContainer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]ManagedContainer, len(f.managed))
	copy(out, f.managed)
	return out, nil
}

func testService(t *testing.T, maxContainers int, authToken string) (*Service, *fakeDockerBackend, string, string) {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	if err := os.MkdirAll(filepath.Join(dataDir, "tasks"), 0o750); err != nil {
		t.Fatal(err)
	}
	fb := newFakeDocker()
	svc, err := NewService(Config{
		Image:            "liminwall-local:offensive@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		SandboxNetwork:   "liminwall_sandbox",
		HostDataDir:      "/srv/liminwall/data",
		ContainerDataDir: dataDir,
		HostRuntimeDir:   "/srv/liminwall/.local-runtime/launcher-tokens",
		RuntimeDir:       runtimeDir,
		HostSkillsDir:    "/srv/liminwall/skills",
		HostICELockDir:   "/srv/liminwall/.local-runtime/ice-lock",
		MaxContainers:    maxContainers,
		AuthToken:        authToken,
	}, fb)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, fb, dataDir, runtimeDir
}

func TestValidateTaskIDRejectsTraversalAndOverflow(t *testing.T) {
	invalid := []string{
		"", "0", "-1", "01", "../1", "1/2", "1\\2", "1 ", " 1", "abc",
		"99999999999999999999", "9223372036854775808", "1;id",
	}
	for _, raw := range invalid {
		if _, err := ValidateTaskID(raw); err == nil {
			t.Errorf("expected ValidateTaskID(%q) to fail", raw)
		}
	}
	for _, raw := range []string{"1", "42", "9223372036854775807"} {
		if id, err := ValidateTaskID(raw); err != nil || id <= 0 {
			t.Errorf("expected ValidateTaskID(%q) to succeed, got (%d, %v)", raw, id, err)
		}
	}
}

func TestBuildContainerSpecEnforcesHardenedAllowlist(t *testing.T) {
	svc, _, _, _ := testService(t, 4, "secret")
	spec := svc.BuildContainerSpec(42)

	if spec.HostConfig.Privileged {
		t.Fatal("Privileged must be false")
	}
	if !spec.HostConfig.ReadonlyRootfs {
		t.Fatal("ReadonlyRootfs must be true")
	}
	if !spec.HostConfig.Init {
		t.Fatal("Init must be true")
	}
	if len(spec.HostConfig.CapAdd) != 0 {
		t.Fatalf("CapAdd must be empty, got %v", spec.HostConfig.CapAdd)
	}
	if len(spec.HostConfig.CapDrop) != 1 || spec.HostConfig.CapDrop[0] != "ALL" {
		t.Fatalf("CapDrop must be [ALL], got %v", spec.HostConfig.CapDrop)
	}
	if len(spec.HostConfig.SecurityOpt) != 1 || spec.HostConfig.SecurityOpt[0] != "no-new-privileges:true" {
		t.Fatalf("SecurityOpt must require no-new-privileges:true, got %v", spec.HostConfig.SecurityOpt)
	}
	if spec.HostConfig.NetworkMode != "liminwall_sandbox" {
		t.Fatalf("NetworkMode must be sandbox network only, got %q", spec.HostConfig.NetworkMode)
	}
	if len(spec.NetworkingConfig.EndpointsConfig) != 1 {
		t.Fatalf("expected exactly 1 network endpoint, got %v", spec.NetworkingConfig.EndpointsConfig)
	}
	if _, ok := spec.NetworkingConfig.EndpointsConfig["liminwall_sandbox"]; !ok {
		t.Fatalf("expected sandbox endpoint, got %v", spec.NetworkingConfig.EndpointsConfig)
	}
	if spec.HostConfig.Memory != DefaultMemoryBytes || spec.HostConfig.PidsLimit != DefaultPidsLimit {
		t.Fatalf("unexpected resource caps: mem=%d pids=%d", spec.HostConfig.Memory, spec.HostConfig.PidsLimit)
	}
	if len(spec.Env) != 0 {
		t.Fatalf("runner container must receive zero env vars (no LIMINWALL_* or DOCKER_HOST), got %v", spec.Env)
	}

	// Verify ONLY task 42's workspace and cmd-output are mounted (never parent dirs or sibling tasks).
	var sawTask42, sawCmdOut42, sawToken bool
	for _, b := range spec.HostConfig.Binds {
		if strings.Contains(b, "docker.sock") {
			t.Fatalf("docker.sock must never be mounted in runner container: %s", b)
		}
		if strings.HasSuffix(b, ":/app/data/tasks") {
			t.Fatalf("parent data/tasks must not be mounted in per-task container: %s", b)
		}
		if strings.HasSuffix(b, ":/app/data/cmd-output:ro") || strings.HasSuffix(b, ":/app/data/cmd-output") {
			t.Fatalf("shared data/cmd-output root must not be mounted in per-task container: %s", b)
		}
		if b == "/srv/liminwall/data/tasks/42:/app/data/tasks/42" {
			sawTask42 = true
		}
		if b == "/srv/liminwall/data/cmd-output/tasks/42:/app/data/cmd-output/tasks/42:ro" {
			sawCmdOut42 = true
		}
		if b == "/srv/liminwall/.local-runtime/launcher-tokens/task-42.token:/run/liminwall-runner/token:ro" {
			sawToken = true
		}
	}
	if !sawTask42 || !sawCmdOut42 || !sawToken {
		t.Fatalf("missing required per-task binds (task42=%v cmdOut42=%v token=%v): %v", sawTask42, sawCmdOut42, sawToken, spec.HostConfig.Binds)
	}
	epLine := strings.Join(spec.Entrypoint, " ")
	if !strings.Contains(epLine, "-reject-self-peer") || !strings.Contains(epLine, "-token-file /run/liminwall-runner/token") {
		t.Fatalf("entrypoint must enforce -reject-self-peer and -token-file: %s", epLine)
	}
	if spec.Labels[LabelManaged] != "true" || spec.Labels[LabelRole] != RoleValue || spec.Labels[LabelTaskID] != "42" {
		t.Fatalf("unexpected labels: %v", spec.Labels)
	}
}

func TestNewServiceFailsClosedWithoutAuthToken(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	if _, err := NewService(Config{
		Image:            "liminwall-local:offensive",
		SandboxNetwork:   "liminwall_sandbox",
		HostDataDir:      "/srv/liminwall/data",
		ContainerDataDir: dataDir,
		HostRuntimeDir:   "/srv/liminwall/.local-runtime/launcher-tokens",
		RuntimeDir:       runtimeDir,
		AuthToken:        "",
	}, newFakeDocker()); err == nil {
		t.Fatal("expected NewService to reject empty AuthToken (fail closed)")
	}
}

func TestStartTaskRejectsSymlinkTaskDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privilege on Windows")
	}
	svc, _, dataDir, _ := testService(t, 4, "test-auth-token")
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dataDir, "tasks", "77")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := svc.StartTask(context.Background(), "77"); err == nil {
		t.Fatal("expected symlinked task dir to be rejected")
	}
	// Also reject symlinked cmd-output/tasks/<id> so spilled output cannot be redirected.
	if err := os.MkdirAll(filepath.Join(dataDir, "cmd-output", "tasks"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dataDir, "cmd-output", "tasks", "78")); err != nil {
		t.Fatalf("cmd-output symlink: %v", err)
	}
	if _, err := svc.StartTask(context.Background(), "78"); err == nil {
		t.Fatal("expected symlinked cmd-output task dir to be rejected")
	}
}

func TestHTTPAPILifecycleAuthLimitUnknownFieldsAndOrphanCleanup(t *testing.T) {
	svc, fb, _, runtimeDir := testService(t, 2, "top-secret-launcher-token")
	ts := httptest.NewServer(svc.NewHandler())
	defer ts.Close()

	// 1. Missing/wrong bearer token must fail closed with 401.
	resp, err := http.Post(ts.URL+"/v1/tasks/10/start", "application/json", bytes.NewBufferString("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// 2. Unknown JSON fields must be rejected with 400 (cannot inject Privileged/Binds).
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/tasks/10/start", bytes.NewBufferString(`{"Privileged":true}`))
	req.Header.Set("Authorization", "Bearer top-secret-launcher-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown JSON field, got %d", resp.StatusCode)
	}

	// 3. Invalid task ID rejected with 400.
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/v1/tasks/01/start", bytes.NewBufferString(`{}`))
	req.Header.Set("Authorization", "Bearer top-secret-launcher-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for leading-zero task id, got %d", resp.StatusCode)
	}

	// 4. Client start task 10 & 20 -> distinct containers and distinct random tokens.
	cl, err := NewClient(ts.URL, "top-secret-launcher-token")
	if err != nil {
		t.Fatal(err)
	}
	ep10, err := cl.StartTaskRunner(context.Background(), "10")
	if err != nil {
		t.Fatalf("start task 10: %v", err)
	}
	ep20, err := cl.StartTaskRunner(context.Background(), "20")
	if err != nil {
		t.Fatalf("start task 20: %v", err)
	}
	if ep10.ContainerID == ep20.ContainerID || ep10.Addr == ep20.Addr || ep10.Token == ep20.Token {
		t.Fatalf("tasks 10 and 20 must get distinct containers/addrs/tokens: %+v vs %+v", ep10, ep20)
	}
	// Token file written for task 10 must match returned token.
	rawTok, err := os.ReadFile(filepath.Join(runtimeDir, "task-10.token"))
	if err != nil || strings.TrimSpace(string(rawTok)) != ep10.Token {
		t.Fatalf("token file mismatch: err=%v file=%q ep=%q", err, string(rawTok), ep10.Token)
	}

	// 5. MaxContainers=2 must reject a 3rd task with 429 fail-closed.
	if _, err := cl.StartTaskRunner(context.Background(), "30"); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("expected HTTP 429 limit error for 3rd task, got %v", err)
	}

	// 6. GET /v1/tasks lists active tasks WITHOUT leaking tokens.
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/v1/tasks", nil)
	req.Header.Set("Authorization", "Bearer top-secret-launcher-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var listRaw bytes.Buffer
	_, _ = listRaw.ReadFrom(resp.Body)
	resp.Body.Close()
	if strings.Contains(listRaw.String(), ep10.Token) || strings.Contains(listRaw.String(), ep20.Token) {
		t.Fatal("GET /v1/tasks leaked runner authentication token")
	}
	var parsed struct {
		Tasks []EndpointSummary `json:"tasks"`
	}
	if err := json.Unmarshal(listRaw.Bytes(), &parsed); err != nil || len(parsed.Tasks) != 2 {
		t.Fatalf("expected 2 listed tasks, got err=%v tasks=%+v", err, parsed.Tasks)
	}

	// 7. Stop task 10 removes container and token file, freeing capacity for task 30.
	if err := cl.StopTaskRunner(context.Background(), "10"); err != nil {
		t.Fatalf("stop task 10: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, "task-10.token")); !os.IsNotExist(err) {
		t.Fatalf("expected task-10.token removed on stop, got %v", err)
	}
	if _, err := cl.StartTaskRunner(context.Background(), "30"); err != nil {
		t.Fatalf("expected task 30 to succeed after stopping task 10: %v", err)
	}

	// 8. Startup CleanupOrphans removes all lingering managed containers and token files.
	removed, err := svc.CleanupOrphans(context.Background())
	if err != nil {
		t.Fatalf("CleanupOrphans: %v", err)
	}
	if removed != 2 {
		t.Fatalf("expected 2 orphan containers removed, got %d (backend removed=%v)", removed, fb.removed)
	}
	if len(svc.ListTasks()) != 0 {
		t.Fatalf("expected 0 active tasks after CleanupOrphans, got %d", len(svc.ListTasks()))
	}
}

func TestStartTaskConcurrentSameIDSingleContainerAndValidToken(t *testing.T) {
	svc, fb, _, runtimeDir := testService(t, 4, "auth-token")
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	fb.createHook = func(string) {
		once.Do(func() {
			entered <- struct{}{}
			<-release
		})
	}

	const N = 8
	eps := make([]Endpoint, N)
	errs := make([]error, N)
	var wg sync.WaitGroup
	wg.Add(N)
	for i := 0; i < N; i++ {
		go func(idx int) {
			defer wg.Done()
			eps[idx], errs[idx] = svc.StartTask(context.Background(), "42")
		}(i)
	}
	<-entered
	close(release)
	wg.Wait()

	for i := 0; i < N; i++ {
		if errs[i] != nil {
			t.Fatalf("goroutine %d failed: %v", i, errs[i])
		}
		if eps[i] != eps[0] {
			t.Fatalf("goroutine %d got different endpoint %+v vs %+v", i, eps[i], eps[0])
		}
	}
	if fb.createCount != 1 {
		t.Fatalf("expected exactly 1 CreateContainer for concurrent same-task starts, got %d", fb.createCount)
	}
	rawTok, err := os.ReadFile(filepath.Join(runtimeDir, "task-42.token"))
	if err != nil || strings.TrimSpace(string(rawTok)) != eps[0].Token {
		t.Fatalf("token file must match single returned token: err=%v file=%q ep=%q", err, string(rawTok), eps[0].Token)
	}
}

func TestStartTaskConcurrentDifferentIDsStrictlyEnforcesMaxContainers(t *testing.T) {
	svc, fb, _, _ := testService(t, 3, "auth-token")
	release := make(chan struct{})
	var activeCreating int
	var mu sync.Mutex
	allIn := make(chan struct{})
	fb.createHook = func(string) {
		mu.Lock()
		activeCreating++
		if activeCreating == 3 {
			close(allIn)
		}
		mu.Unlock()
		<-release
	}

	const total = 10
	errs := make([]error, total)
	var wg sync.WaitGroup
	wg.Add(total)
	for i := 0; i < total; i++ {
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = svc.StartTask(context.Background(), fmt.Sprintf("%d", idx+1))
		}(i)
	}
	<-allIn
	close(release)
	wg.Wait()

	okCount := 0
	limitCount := 0
	for _, err := range errs {
		if err == nil {
			okCount++
		} else if err == ErrLimitReached {
			limitCount++
		} else {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if okCount != 3 || limitCount != total-3 || fb.createCount != 3 {
		t.Fatalf("expected exactly 3 starts and %d limit rejections, got ok=%d limit=%d creates=%d", total-3, okCount, limitCount, fb.createCount)
	}
}

func TestFailedStopPreservesActiveStateAndAllowsRetry(t *testing.T) {
	svc, fb, _, runtimeDir := testService(t, 2, "auth-token")
	ep, err := svc.StartTask(context.Background(), "55")
	if err != nil {
		t.Fatalf("StartTask: %v", err)
	}

	// Simulate transient Docker removal error.
	fb.mu.Lock()
	fb.removeErr = fmt.Errorf("transient docker daemon error")
	fb.mu.Unlock()
	if err := svc.StopTask(context.Background(), "55"); err == nil {
		t.Fatal("expected StopTask to return removal error")
	}
	// Active entry and token file must still be tracked so retry removes the container.
	if len(svc.ListTasks()) != 1 {
		t.Fatalf("expected task 55 to remain tracked after failed stop, got %+v", svc.ListTasks())
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, "task-55.token")); err != nil {
		t.Fatalf("token file must remain intact after failed stop: %v", err)
	}
	// Subsequent StartTask returns existing healthy record instead of colliding on container name.
	epAgain, err := svc.StartTask(context.Background(), "55")
	if err != nil || epAgain != ep {
		t.Fatalf("StartTask after failed stop returned (%+v, %v), want %+v", epAgain, err, ep)
	}

	// Once Docker recovers, StopTask retry succeeds and clears state cleanly.
	fb.mu.Lock()
	fb.removeErr = nil
	fb.mu.Unlock()
	if err := svc.StopTask(context.Background(), "55"); err != nil {
		t.Fatalf("StopTask retry failed: %v", err)
	}
	if len(svc.ListTasks()) != 0 {
		t.Fatalf("expected 0 active tasks after retry stop, got %+v", svc.ListTasks())
	}
}

func TestStartAndStopRaceLeavesNoOrphanContainer(t *testing.T) {
	svc, fb, _, _ := testService(t, 4, "auth-token")
	inCreate := make(chan struct{})
	release := make(chan struct{})
	fb.createHook = func(string) {
		close(inCreate)
		<-release
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = svc.StartTask(context.Background(), "88")
	}()
	<-inCreate
	go func() {
		defer wg.Done()
		_ = svc.StopTask(context.Background(), "88")
	}()
	close(release)
	wg.Wait()

	if len(svc.ListTasks()) != 0 {
		t.Fatalf("expected StopTask waiting behind StartTask to remove container, got %+v", svc.ListTasks())
	}
	if managed, _ := fb.ListManagedContainers(context.Background()); len(managed) != 0 {
		t.Fatalf("expected zero managed containers remaining, got %+v", managed)
	}
}

func TestStartTaskDetectsDirSwapDuringCreateStartTOCTOU(t *testing.T) {
	svc, fb, dataDir, runtimeDir := testService(t, 4, "auth-token")
	taskDir := filepath.Join(dataDir, "tasks", "17")
	swappedAway := filepath.Join(dataDir, "tasks", "17-swapped-away")

	fb.createHook = func(string) {
		// Simulate a concurrent writer replacing data/tasks/17 between pre-check and start.
		if err := os.Rename(taskDir, swappedAway); err != nil {
			t.Errorf("rename task dir in TOCTOU hook: %v", err)
			return
		}
		if err := os.Mkdir(taskDir, 0o750); err != nil {
			t.Errorf("recreate replacement task dir in TOCTOU hook: %v", err)
		}
	}

	_, err := svc.StartTask(context.Background(), "17")
	if err != ErrSymlinkPath {
		t.Fatalf("expected ErrSymlinkPath on bind-window directory swap, got %v", err)
	}
	if len(svc.ListTasks()) != 0 {
		t.Fatalf("expected zero active tasks after TOCTOU rejection, got %+v", svc.ListTasks())
	}
	if managed, _ := fb.ListManagedContainers(context.Background()); len(managed) != 0 {
		t.Fatalf("expected created container to be removed on TOCTOU rejection, got %+v", managed)
	}
	if _, statErr := os.Stat(filepath.Join(runtimeDir, "task-17.token")); !os.IsNotExist(statErr) {
		t.Fatalf("expected token file to be cleaned up on TOCTOU rejection, got %v", statErr)
	}
}
