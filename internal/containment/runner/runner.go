// Package runner runs the commands the server starts for agents in another container, whose
// only way out is the recording proxy (RFC 0004).
//
// The server's process finds a relay under the name "bash" first on its PATH (Install). The
// agent framework starts "bash -c ..." as it always did; the relay hands the command to the
// runner (Serve) and carries its input, output, terminal size and exit code. When the runner
// cannot be reached the command fails: it is never run next to the server instead.
package runner

import (
	"bufio"
	"encoding/gob"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AddrVar names the environment variable holding the runner's address (host:port). The relay
// reads it, so the agent's shell environment must keep it (see agent.secretEnvKey).
const AddrVar = "LIMINWALL_RUNNER_ADDR"

// BrowserAddrVar optionally points browser MCP traffic to a dedicated browser-runner
// container (RFC 0004 / #248 Option B) so command execution keeps strict default seccomp.
const BrowserAddrVar = "LIMINWALL_BROWSER_RUNNER_ADDR"

// TokenVar optionally holds a shared authentication secret for the runner relay
// (#202 / #245). ForwardEnv never forwards it into commands running in the runner.
const TokenVar = "LIMINWALL_RUNNER_TOKEN"

// TokenFileVar optionally points to a file containing the shared runner relay
// authentication token (#245) so secrets do not need to be placed in compose env.
const TokenFileVar = "LIMINWALL_RUNNER_TOKEN_FILE"

// BrowserTokenVar optionally holds a dedicated authentication secret for the
// dedicated browser-runner relay (#245 / #248), kept separate from TokenVar so
// browser MCP processes running without Landlock cannot use it against the shared runner.
const BrowserTokenVar = "LIMINWALL_BROWSER_RUNNER_TOKEN"

// BrowserTokenFileVar optionally points to a file containing the dedicated
// browser-runner relay authentication token (#245 / #248).
const BrowserTokenFileVar = "LIMINWALL_BROWSER_RUNNER_TOKEN_FILE"

func readTokenFromEnv(envVar, fileVar string) string {
	if tok := strings.TrimSpace(os.Getenv(envVar)); tok != "" {
		return tok
	}
	if p := strings.TrimSpace(os.Getenv(fileVar)); p != "" {
		if raw, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(raw))
		}
	}
	return ""
}

// DefaultToken returns the configured shared runner relay token from
// LIMINWALL_RUNNER_TOKEN, falling back to reading LIMINWALL_RUNNER_TOKEN_FILE.
func DefaultToken() string {
	return readTokenFromEnv(TokenVar, TokenFileVar)
}

// DefaultBrowserToken returns the configured dedicated browser-runner relay token
// from LIMINWALL_BROWSER_RUNNER_TOKEN or LIMINWALL_BROWSER_RUNNER_TOKEN_FILE. It never
// falls back to DefaultToken so the browser-runner and shared runner stay isolated.
func DefaultBrowserToken() string {
	return readTokenFromEnv(BrowserTokenVar, BrowserTokenFileVar)
}

// ServeOptions configures security controls on ServeWithOptions.
type ServeOptions struct {
	LockdownFile         string
	Token                string        // if non-empty, every message must carry this exact Token
	RejectSelfPeer       bool          // if true, drop connections from loopback or the runner's own IPs (#202)
	DisableLandlock      bool          // if true, skip per-run Landlock confinement (#202 Option C)
	DisableSeccompNotify bool          // if true, skip SECCOMP_RET_USER_NOTIF real-time syscall observer (RFC 0005 5d Phase 2)
	ObserveInterval      time.Duration // /proc observer polling interval (defaults to 1s; #249)
}

// DirVar names the environment variable in which the server tells the relay the work folder of
// the command it starts (agent.shellEnv). The relay cannot find that name itself: its own working
// directory is the folder a link led to, not the folder the server named, and the runner decides
// whose HOME a command gets from the name (runHome). So a command of the runner that puts a link
// in a run folder's place must not change what the relay sends.
const DirVar = "LIMINWALL_RUNNER_DIR"

// LockdownFileVar optionally points the runner to a private persistent marker
// file (outside the shared dataDir) so LEVEL 5 ABSOLUTE ICE survives a runner
// process restart even before the server's background resync reconnects.
const LockdownFileVar = "LIMINWALL_RUNNER_LOCKDOWN_FILE"

// ResolveLockdownFile returns the configured persistent lockdown marker path, or "".
func ResolveLockdownFile() string {
	return strings.TrimSpace(os.Getenv(LockdownFileVar))
}

// workDir is the working directory the relay sends: the one the server named, or the relay's own
// when the server named none (what it starts from its own directory, such as a stdio MCP server).
func workDir() string {
	if dir := os.Getenv(DirVar); filepath.IsAbs(dir) {
		return dir
	}
	dir, _ := os.Getwd()
	return dir
}

// Installed reports whether Install put the relay on PATH: commands this process starts as
// "bash" now run in the runner.
var Installed bool

// msg is the one frame type of the relay protocol, gob-encoded in both directions.
type msg struct {
	Kind  byte
	Token string // optional relay authentication token (#202 / #245)
	Data  []byte // kStdin, kStdout, kStderr
	Code  int    // kExit

	// kStart only. Rows and Cols are also sent with kResize.
	Args       []string
	Dir        string
	Env        []string
	TTY        bool
	Rows, Cols uint16

	// kEvent only (#249 runner process observer).
	Event *ObserveEvent
}

const (
	kStart byte = iota + 1
	kStdin
	kStdinEOF
	kResize
	kStdout
	kStderr
	kExit
	// Liminwall ICE (RFC 0009 Phase 2) runner process-group control messages.
	kKillDir // Dir = target directory; SIGKILL every active process group rooted at or under Dir, and the processes attributed to it (#249)
	kKillAll // activate runner lockdown and SIGKILL every active process group and every process the runner started or adopted
	kUnlock  // lift runner lockdown after explicit human recovery
	kAck     // control reply; Code = process groups killed plus attributed processes outside them (or status flag / -1 on error)
	kStatus  // query whether runner lockdown is currently active (reply kAck Code=1 locked, 0 normal)
	// RFC 0005 5d (#249) suspicious runner process observation stream.
	kWatch // server subscribes to suspicious runner socket/process events (reply kAck Code=0 followed by kEvent stream)
	kEvent // runner pushes one minimized ObserveEvent to a kWatch subscriber
)

const controlTimeout = 3 * time.Second

// DirMatchesTarget reports whether cmdDir equals targetDir or lies inside it.
// Uses cleaned relative paths so sibling prefixes like ".../tasks/10" never
// match ".../tasks/1".
func DirMatchesTarget(cmdDir, targetDir string) bool {
	if strings.TrimSpace(cmdDir) == "" || strings.TrimSpace(targetDir) == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(targetDir), filepath.Clean(cmdDir))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func sendControl(addr string, m msg) (int, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return 0, nil
	}
	if m.Token == "" {
		m.Token = DefaultToken()
	}
	conn, err := net.DialTimeout("tcp", addr, controlTimeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(controlTimeout))
	bw := bufio.NewWriter(conn)
	if err := gob.NewEncoder(bw).Encode(m); err != nil {
		return 0, err
	}
	if err := bw.Flush(); err != nil {
		return 0, err
	}
	var reply msg
	if err := gob.NewDecoder(conn).Decode(&reply); err != nil {
		return 0, err
	}
	if reply.Kind != kAck {
		return 0, fmt.Errorf("runner: unexpected control reply kind %d", reply.Kind)
	}
	return reply.Code, nil
}

// KillTaskProcessesWithToken is KillTaskProcesses with an explicit per-runner token (#245).
func KillTaskProcessesWithToken(addr, token, taskDir string) (int, error) {
	if strings.TrimSpace(addr) == "" || strings.TrimSpace(taskDir) == "" {
		return 0, nil
	}
	return sendControl(addr, msg{Kind: kKillDir, Token: token, Dir: filepath.Clean(taskDir)})
}

// KillTaskProcesses asks the runner at addr to SIGKILL every active process
// group whose working directory equals or lies beneath taskDir (LEVEL 4 BLACK ICE).
// Returns (0, nil) when addr or taskDir is empty (no remote runner configured).
func KillTaskProcesses(addr, taskDir string) (int, error) {
	return KillTaskProcessesWithToken(addr, "", taskDir)
}

// LockdownAll asks the runner at addr to SIGKILL every active process group
// and refuse all new command executions until Unlock is called (LEVEL 5 ABSOLUTE ICE).
func LockdownAll(addr string) (int, error) {
	return sendControl(addr, msg{Kind: kKillAll})
}

// Unlock clears runner lockdown after explicit human administrator recovery.
func Unlock(addr string) error {
	code, err := sendControl(addr, msg{Kind: kUnlock})
	if err != nil {
		return err
	}
	if code < 0 {
		return fmt.Errorf("runner: failed to clear persistent lockdown marker")
	}
	return nil
}

// QueryLockdown reports whether the runner at addr currently has ABSOLUTE ICE
// lockdown engaged. Returns (false, nil) when addr is empty.
func QueryLockdown(addr string) (bool, error) {
	if strings.TrimSpace(addr) == "" {
		return false, nil
	}
	code, err := sendControl(addr, msg{Kind: kStatus})
	if err != nil {
		return false, err
	}
	return code != 0, nil
}

// Wrap returns the command line that starts name in the runner when the relay is installed,
// and name and args unchanged otherwise. env is given to the command through env(1), because
// the relay forwards only the variables it knows (forwardEnv).
func Wrap(name string, args []string, env map[string]string) (string, []string) {
	if !Installed {
		return name, args
	}
	out := []string{"-c", `exec "$0" "$@"`, "env"}
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	return "bash", append(append(out, name), args...)
}

// forwardNames are the variables a command needs from the server's side: how to reach the
// recording proxy, which CA to trust, and the framework's no-prompt defaults. Everything else
// in the server's environment stays behind — it is not blanked, it is never sent.
var forwardNames = map[string]bool{
	"NODE_USE_ENV_PROXY": true,
	"SSL_CERT_FILE":      true, "CURL_CA_BUNDLE": true, "REQUESTS_CA_BUNDLE": true,
	"GIT_SSL_CAINFO": true, "NODE_EXTRA_CA_CERTS": true,
	"PAGER": true, "GIT_PAGER": true, "SYSTEMD_PAGER": true, "DEBIAN_FRONTEND": true,
	"TERM": true,
}

var proxyNames = map[string]bool{
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true,
	"http_proxy": true, "https_proxy": true, "all_proxy": true,
}

// forwardEnv picks what the relay sends out of its own environment ("KEY=value" entries).
// A proxy variable is sent only when it points at this host: that is the recording proxy, which
// the runner reaches on the same loopback address. An operator's own egress proxy, set for the
// server and possibly carrying a password, is of no use in the runner and is not sent.
func forwardEnv(environ []string) []string {
	var out []string
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		switch {
		case !ok:
		case forwardNames[k], strings.HasPrefix(k, "TOOL_"): // TOOL_<NAME>: a custom tool's parameters
			out = append(out, kv)
		case proxyNames[k]:
			if u, err := url.Parse(v); err == nil {
				if ip := net.ParseIP(u.Hostname()); u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback()) {
					out = append(out, kv)
				}
			}
		}
	}
	return out
}

// InSandbox reports whether a connection from remoteAddr ("ip:port") must be treated as coming
// from the sandbox network: it does come from there, or its address cannot be read.
func InSandbox(remoteAddr string, sandbox *net.IPNet) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	ip := net.ParseIP(host)
	return err != nil || ip == nil || sandbox.Contains(ip)
}
