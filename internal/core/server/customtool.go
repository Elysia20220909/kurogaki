package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/containment/guard"
	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
	"github.com/Elysia20220909/liminwall/internal/containment/runner"
	"github.com/Elysia20220909/liminwall/internal/containment/torpolicy"
	"github.com/Elysia20220909/liminwall/internal/containment/traffic"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
)

// 本文件实现自定义工具执行器(docs/自定义工具设计.md)。system=false 的 tools 行按
// kind 分派:command(渲染命令→复用 Bash 底层 run)、script(仅 Python;写临时文件、
// stdin=参数 JSON + env TOOL_*、用配置的解释器)、http(原生请求+可设代理)。这些工具
// 像流量/编排工具一样 seed 不需要(它们本就在 tools 表),经 hostTools 注入、按绑定过滤。

// ---------- 自定义工具 CRUD ----------

type customToolReq struct {
	Key         string          `json:"key"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
	Kind        string          `json:"kind"` // command | script | http
	Exec        json.RawMessage `json:"exec"`
	Deferred    bool            `json:"deferred"`
}

var reToolKey = reAgentKey // 同 agent key 规则:小写字母开头 + 小写字母/数字/下划线

// ユーザー定義ツールの CRUD・試験実行エンドポイントが writeErr で利用者へ返す検証
// エラー応答を日本語に固定する。エージェントが読むツール実行結果（actool.Errorf）とツール
// スキーマの description は頭脳境界なので、中国語の原文を保つ（BRIEF の性能保全方針）。
var (
	errCustomToolKeyFormat          = locale.T("key は小文字で始め、小文字・数字・アンダースコアのみ使えます")
	errCustomToolKindInvalid        = locale.T("kind の値は command, script, http, shell のいずれかにしてください")
	errCustomToolHTTPSchemaRequired = locale.T("http ツールには、パラメーターの JSON Schema を必ず指定してください(空にはできません)")
	errCustomToolKeyExists          = locale.T("すでに存在する key です(組み込みまたはカスタムツール)")
	errCustomToolEditCustomOnly     = locale.T("カスタムツールのみ編集できます")
	errCustomToolBadBody            = locale.T("リクエスト本文が正しくありません")
	errCustomToolShellNoExec        = locale.T("shell 種類のツールは bash 環境の宣言のため、実行する内容はありません")
	errCustomToolUnknownKindPrefix  = locale.T("不明なツールの種類です: ")
	// 入力した URL は引用しない（パスワードが入りうるため）。
	errCustomToolProxyInvalid = locale.T("http ツールのプロキシの URL が正しくありません。http://、https://、または socks5:// で始まり、ホストを含む URL を入力してください（空にすると直接接続します）")
)

func (s *Server) pgCreateCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req customToolReq
	if err := decode(r, &req); err != nil {
		writeDecodeErr(w, err)
		return
	}
	req.Key = strings.TrimSpace(req.Key)
	if !reToolKey.MatchString(req.Key) {
		writeErr(w, 400, errCustomToolKeyFormat)
		return
	}
	if req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell" {
		writeErr(w, 400, errCustomToolKindInvalid)
		return
	}
	if req.Kind == "http" && !hasSchemaProps(req.Schema) {
		writeErr(w, 400, errCustomToolHTTPSchemaRequired)
		return
	}
	cleanExec, _, _, err := prepareCustomToolExecSave(nil, req.Kind, req.Exec)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if exist, _ := pg.GetTool(req.Key); exist != nil {
		writeErr(w, 409, errCustomToolKeyExists)
		return
	}
	if err := pg.CreateCustomTool(&db.Tool{
		Key: req.Key, Description: req.Description, Schema: req.Schema, Agents: req.Agents,
		Enabled: req.Enabled, Kind: req.Kind, Exec: cleanExec, Deferred: req.Deferred,
	}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"key": req.Key})
}

func (s *Server) pgUpdateCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	existing, err := pg.GetTool(key)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if existing == nil || existing.System {
		writeErr(w, 400, errCustomToolEditCustomOnly)
		return
	}
	var req customToolReq
	if err := decode(r, &req); err != nil {
		writeDecodeErr(w, err)
		return
	}
	if req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell" {
		writeErr(w, 400, errCustomToolKindInvalid)
		return
	}
	if req.Kind == "http" && !hasSchemaProps(req.Schema) {
		writeErr(w, 400, errCustomToolHTTPSchemaRequired)
		return
	}
	cleanExec, keepHeaders, keepProxy, err := prepareCustomToolExecSave(existing, req.Kind, req.Exec)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.UpdateCustomTool(&db.Tool{
		Key: key, Description: req.Description, Schema: req.Schema, Agents: req.Agents,
		Enabled: req.Enabled, Kind: req.Kind, Exec: cleanExec, Deferred: req.Deferred,
		KeepStoredHeaders: keepHeaders, KeepStoredProxy: keepProxy,
	}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) pgDeleteCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	if err := pg.DeleteCustomTool(key); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": key})
}

// testToolReq is a dry-run request from the editor: run the given (possibly unsaved)
// exec spec with sample params, without persisting the tool. Same executor path as a
// real tool call — it runs arbitrary command/script/http on the server, which the
// custom-tool feature already allows, so no new capability is granted.
type testToolReq struct {
	Key    string          `json:"key,omitempty"` // optional existing tool key to resolve masked headers/proxy safely
	Kind   string          `json:"kind"`          // command | script | http
	Exec   json.RawMessage `json:"exec"`
	Params map[string]any  `json:"params"`
}

// pgTestCustomTool executes an exec spec once and returns its raw output + error
// flag, so the editor can debug a tool before saving it. Per-kind timeouts still
// apply from the exec spec (with defaults); the outer ceiling is a hard backstop.
func (s *Server) pgTestCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req testToolReq
	if err := decode(r, &req); err != nil {
		if !rejectTooLarge(w, err) {
			writeErr(w, 400, errCustomToolBadBody)
		}
		return
	}
	params := req.Params
	if params == nil {
		params = map[string]any{}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	tc := &actool.ToolContext{WorkingDir: s.m.dir} // run in the project dir, like a real call
	var res actool.Result
	switch req.Kind {
	case "command":
		res, _ = s.runCommandTool(ctx, req.Exec, params, tc)
	case "script":
		res, _ = s.runScriptTool(ctx, "test", req.Exec, params, tc)
	case "http":
		var existing *db.Tool
		if k := strings.TrimSpace(req.Key); k != "" {
			existing, _ = pg.GetTool(k)
		}
		resolvedExec, keepHeaders, keepProxy, err := prepareCustomToolExecSave(existing, "http", req.Exec)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if keepHeaders || keepProxy {
			writeErr(w, 400, errCustomToolUnreadableHeadersDest.Error())
			return
		}
		res, _ = s.runHTTPTool(ctx, resolvedExec, params, tc)
	case "shell":
		writeErr(w, 400, errCustomToolShellNoExec)
		return
	default:
		writeErr(w, 400, errCustomToolUnknownKindPrefix+req.Kind)
		return
	}
	writeJSON(w, 200, map[string]any{"output": res.Flatten(), "is_error": res.IsError})
}

// ---------- Python 解释器(检测 + 入库 + 覆盖) ----------

const settingPythonInterp = "python_interpreter"

// detectPython finds a python interpreter absolute path (python3 preferred).
func detectPython() string {
	for _, c := range []string{"python3", "python"} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

// pythonInterpreter resolves the interpreter: user-set > stored auto-detect > live
// detect. "" only when truly none found.
func (s *Server) pythonInterpreter() string {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return detectPython()
}

// seedPythonInterpreter stores the auto-detected interpreter on startup if unset
// (never clobbers a user-set value).
func (s *Server) seedPythonInterpreter() {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(v) != "" {
		return
	}
	if p := detectPython(); p != "" {
		_ = s.m.pg.SetSetting(settingPythonInterp, p)
		log.Printf(locale.T("[custom-tool] python インタープリターの自動検出: %s"), p)
	}
}

// ---------- exec 规格 ----------

type commandExec struct {
	Command   string `json:"command"`
	TimeoutMs int    `json:"timeout_ms"`
}
type scriptExec struct {
	Code      string `json:"code"`
	TimeoutMs int    `json:"timeout_ms"`
}
type httpExec struct {
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	Headers           map[string]string `json:"headers"`
	Body              string            `json:"body"`
	TimeoutMs         int               `json:"timeout_ms"`
	Proxy             string            `json:"proxy"`
	UseRecordingProxy bool              `json:"use_recording_proxy"`
}

func timeoutOr(ms, def int) time.Duration {
	if ms <= 0 {
		return time.Duration(def) * time.Millisecond
	}
	return time.Duration(ms) * time.Millisecond
}

// ---------- 通用工具构造 ----------

// customTools builds CoreTools for every user-defined (system=false) tool row.
// shell-kind tools are environment hints only — they surface in the Bash tool
// description via ToolResolve and do NOT create callable tool entries here.
func (s *Server) customTools() ([]actool.CoreTool, error) {
	rows, err := s.m.pg.ListCustomTools()
	if err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(rows))
	for _, t := range rows {
		if t.Kind == "shell" {
			continue // shell hints are handled by ToolResolve → Bash description
		}
		out = append(out, s.buildCustomTool(t))
	}
	return out, nil
}

// buildCustomTool turns one custom-tool row into a CoreTool. Empty schema → a thin
// {args:string} (薄壳工具), so command/http templates can use {args}.
func (s *Server) buildCustomTool(t *db.Tool) actool.CoreTool {
	schema := ensureSchema(t.Schema)
	key, kind, execRaw := t.Key, t.Kind, t.Exec
	headersUnreadable, proxyUnreadable := t.HeadersUnreadable, t.ProxyUnreadable
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var params map[string]any
		if len(in) > 0 {
			_ = json.Unmarshal(in, &params)
		}
		if params == nil {
			params = map[string]any{}
		}
		switch kind {
		case "command":
			return s.runCommandTool(ctx, execRaw, params, tc)
		case "script":
			return s.runScriptTool(ctx, key, execRaw, params, tc)
		case "http":
			if headersUnreadable {
				return actool.Errorf("the HTTP tool's stored headers cannot be decrypted, so the request was not sent." + httpToolNoRetry), nil
			}
			if proxyUnreadable {
				return actool.Errorf("the HTTP tool's stored proxy cannot be decrypted, so the request was not sent." + httpToolNoRetry), nil
			}
			return s.runHTTPTool(ctx, execRaw, params, tc)
		default:
			return actool.Errorf("未知自定义工具类型: " + kind), nil
		}
	}
	return actool.Build(actool.Spec{
		Name: key, Description: t.Description, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}

// hasSchemaProps reports whether raw is a JSON-Schema object with ≥1 property.
// http tools require an explicit schema (the auto {args} shell can't name the
// {param} placeholders in URL/headers/body), so an empty schema is rejected.
func hasSchemaProps(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	props, _ := m["properties"].(map[string]any)
	return len(props) > 0
}

// ensureSchema returns the tool's schema, or a thin {args:string} when none given.
func ensureSchema(raw json.RawMessage) map[string]any {
	var m map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	props, _ := m["properties"].(map[string]any)
	if len(props) > 0 {
		return m
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"args": map[string]any{"type": "string", "description": "命令/参数(自由文本)"},
		},
	}
}

// ---------- command:渲染命令 → 复用 Bash 底层 run ----------

func (s *Server) runCommandTool(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec commandExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Command) == "" {
		return actool.Errorf("command 为空"), nil
	}
	cmd := renderTemplate(spec.Command, params, shellQuote)
	// 固定の床（Tor の拒否）: 利用者定義のコマンド型ツールは、組み立てたコマンドを
	// Bash ツールの名前を経ずに直接走らせるので、guard のフック（Bash の入力の検査）を
	// 通らない。HTTP 型と同じく、組み立てた後のコマンドを実行の直前に検査する。
	if hit, _ := torpolicy.CommandUsesTor(cmd); hit {
		return actool.Errorf(guard.TorBlockMessage()), nil
	}
	bashIn, _ := json.Marshal(map[string]any{"command": cmd})
	// 承認ゲート: 組み立てた後のコマンドを、Bash の入力として拒否・確認のルールに掛ける。
	// これが無いと、Bash では止まるコマンドが、道具に包むだけで通る。
	if blocked, reason, _ := s.commandGate().PreToolUse(ctx, "Bash", bashIn); blocked {
		return actool.Errorf(reason), nil
	}
	// 复用 Bash 也在用的底层 run(经 Bash CoreTool.Call):自动继承安全 floor/超时/
	// 代理 env/输出溢出。工具与 Bash 平级、共用底层,不经过 Bash 这个工具让模型调。
	if spec.TimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 120000))
		defer cancel()
	}
	return actool.NewBash().Call(ctx, bashIn, tc)
}

// commandGate returns the approval gate a command tool's rendered command goes through: the
// same rules as the agents' Bash. Without an interceptor (unit tests) only the fixed floor applies.
func (s *Server) commandGate() *hook.Registry {
	var ic *intercept.Interceptor
	if s.m != nil {
		ic = s.m.interceptor
	}
	return guard.NewWithInterceptor(ic).Hooks()
}

// ---------- script(仅 Python):临时文件 + stdin JSON + env ----------

func (s *Server) runScriptTool(ctx context.Context, key string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec scriptExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Code) == "" {
		return actool.Errorf("script code 为空"), nil
	}
	interp := s.pythonInterpreter()
	if interp == "" {
		return actool.Errorf("未配置且未检测到 python 解释器(在系统配置里设置)"), nil
	}
	workDir := s.m.dir
	var sessionEnv []string
	if tc != nil {
		if tc.WorkingDir != "" {
			workDir = tc.WorkingDir
		}
		sessionEnv = tc.Env
	}
	body, err := execPython(ctx, interp, s.m.dir, key, spec.Code, params, workDir, sessionEnv, timeoutOr(spec.TimeoutMs, 120000))
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(actool.Capture(tc, body)), nil
}

// execPython writes the code to a temp .py under workDir/.tools, runs it via interp
// with the params JSON on stdin + scalar params mirrored to TOOL_<NAME> env, and
// returns combined stdout+stderr (with a timeout/exit note). Standalone + testable.
// workDir lies in a runner folder of dataDir (RFC 0004): the script is created inside
// that folder with os.Root, so a link the runner planted cannot lead it out.
func execPython(ctx context.Context, interp, dataDir, key, code string, params map[string]any, workDir string, sessionEnv []string, timeout time.Duration) (string, error) {
	root, toolsDir, err := agent.OpenRunnerDir(dataDir, filepath.Join(workDir, ".tools"))
	if err != nil {
		return "", err
	}
	defer root.Close()
	f, name, err := agent.CreateTempIn(root, toolsDir, key+"-*.py")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer root.Remove(name)
	if _, err := f.WriteString(code); err != nil {
		f.Close()
		return "", err
	}
	f.Close()

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	name, args := runner.Wrap(interp, []string{tmp}, nil) // RFC 0004：ランナーがあれば、そこで動かす
	c := exec.CommandContext(runCtx, name, args...)
	c.Dir = workDir
	base := agent.WithoutSecrets(os.Environ()) // サーバーの秘密はスクリプトに渡さない
	if runner.Installed {
		hasToken := false
		for _, kv := range sessionEnv {
			if strings.HasPrefix(kv, runner.TokenVar+"=") {
				hasToken = true
				break
			}
		}
		if !hasToken {
			if tok := runner.DefaultToken(); tok != "" {
				base = append(base, runner.TokenVar+"="+tok)
			}
		}
	}
	c.Env = append(base, sessionEnv...) // 会话代理 env
	for k, v := range params {          // 标量参数镜像成 TOOL_<NAME>
		if sv, ok := scalarStr(v); ok {
			c.Env = append(c.Env, "TOOL_"+strings.ToUpper(k)+"="+sv)
		}
	}
	pj, _ := json.Marshal(params)
	c.Stdin = bytes.NewReader(pj) // 参数 JSON 走 stdin
	out, err := c.CombinedOutput()
	body := string(out)
	if runCtx.Err() == context.DeadlineExceeded {
		body += "\n... [超时终止] ..."
	} else if err != nil {
		body += "\n[exit: " + err.Error() + "]"
	}
	return body, nil
}

// ---------- http:原生请求 + 代理 ----------

// httpToolAllowLocalEnv lets HTTP tools reach loopback and link-local addresses when set to 1.
const httpToolAllowLocalEnv = "LIMINWALL_HTTP_TOOL_ALLOW_LOCAL"

const httpToolNoRetry = " Do not retry or work around this."

// proxyAddrUnusable reports whether a proxy address, exactly as the client will be given it,
// cannot be dialed: it does not parse, or it has no host. A client given such an address must
// send nothing (#234): net/http and norma leave the proxy off when it does not parse, so the
// request would leave this machine directly. The scheme is not checked here; net/http refuses
// one it does not know.
func proxyAddrUnusable(raw string) bool {
	u, err := url.Parse(raw)
	return err != nil || u.Host == ""
}

// httpToolProxyInvalid reports whether an http tool's exec names a proxy that is not a valid
// proxy URL (traffic.ValidateProxyURL), for the editor to refuse before saving. An empty proxy
// (direct) and the other kinds pass.
func httpToolProxyInvalid(kind string, execRaw json.RawMessage) bool {
	if kind != "http" {
		return false
	}
	var spec httpExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Proxy) == "" {
		return false
	}
	_, err := traffic.ValidateProxyURL(spec.Proxy)
	return err != nil
}

// directHTTPToolTransport is the transport of an HTTP tool that has no proxy of its own. The
// request leaves from the server process, so the address is checked when the connection is made
// (after name resolution, on redirects too): loopback and link-local hold liminwall's own API, the
// database, and the cloud metadata endpoint. A proxy from the server's environment is still dialed.
func directHTTPToolTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	direct := true // one client sends its requests one after another, so this follows the current one
	tr.Proxy = func(r *http.Request) (*url.URL, error) {
		pu, err := http.ProxyFromEnvironment(r)
		direct = pu == nil
		return pu, err
	}
	tr.DialContext = (&net.Dialer{Timeout: 30 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		if !direct || os.Getenv(httpToolAllowLocalEnv) == "1" {
			return nil
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if notify.IsBlockedDialIP(net.ParseIP(host)) {
			return errLocalHTTPToolTarget(host)
		}
		return nil
	}}).DialContext
	return tr
}

func errLocalHTTPToolTarget(host string) error {
	return fmt.Errorf("HTTP tools do not connect to local or link-local addresses (%s); an administrator can allow it with %s=1.%s", host, httpToolAllowLocalEnv, httpToolNoRetry)
}

// httpToolLookupIP resolves a name for checkProxiedHTTPToolTarget. A variable so that a test can
// count the lookups.
var httpToolLookupIP = net.DefaultResolver.LookupIP

// checkProxiedHTTPToolTarget is directHTTPToolTransport's address check for a request that goes
// through a proxy: there the proxy makes the connection, so the host is looked at before sending.
// A name that does not resolve here passes: some names only the proxy can resolve.
// shortcut: the proxy resolves the name again, so a name that changes its address in between gets
// through; check the address where the proxy dials if that ever matters.
func checkProxiedHTTPToolTarget(ctx context.Context, host string) error {
	if os.Getenv(httpToolAllowLocalEnv) == "1" {
		return nil
	}
	ips, _ := httpToolLookupIP(ctx, "ip", host)
	for _, ip := range ips {
		if notify.IsBlockedDialIP(ip) {
			return errLocalHTTPToolTarget(host)
		}
	}
	return nil
}

func (s *Server) runHTTPTool(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec httpExec
	_ = json.Unmarshal(execRaw, &spec)
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = "GET"
	}
	rawURL := renderTemplate(spec.URL, params, identity)
	if strings.TrimSpace(rawURL) == "" {
		return actool.Errorf("http url 为空"), nil
	}
	// 固定の床（Tor の拒否）: 利用者定義の HTTP ツールは、宛先を実行時に組み立て、
	// プロキシも自分で持つので、guard のフック（ツール入力の検査）では捕まえられない。
	// 組み立てた後の宛先と、実際に使うプロキシを、送信の直前に検査する（package torpolicy）。
	if torpolicy.HostIsOnion(rawURL) || torpolicy.ProxyIsTor(spec.Proxy) {
		return actool.Errorf(guard.TorBlockMessage()), nil
	}
	// 道具のプロキシを解析できないときは送らない。httpProxyTransport は、解析できないと nil
	// （直接の接続）を返すので、プロキシを通すつもりの要求が、黙ってこの機械から出ていく（#234）。
	// 画面からの保存では断る（httpToolProxyInvalid）が、以前の版で保存した値と、エージェントが作った道具がある。
	if p := strings.TrimSpace(spec.Proxy); p != "" && proxyAddrUnusable(p) { // httpProxyTransport trims it too
		return actool.Errorf("the HTTP tool's proxy address cannot be parsed, so the request was not sent." + httpToolNoRetry), nil
	}
	// http://host{path} に「@別のホスト/」を入れると、host はユーザー名になり、宛先が入れ替わる。
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if parsedURL.User != nil {
		return actool.Errorf("a URL with user@ is not allowed in an HTTP tool." + httpToolNoRetry), nil
	}
	scheme := strings.ToLower(parsedURL.Scheme)
	if parsedURL.Opaque != "" || (scheme != "http" && scheme != "https") || parsedURL.Hostname() == "" {
		return actool.Errorf("an HTTP tool URL must use http or https with a valid host." + httpToolNoRetry), nil
	}
	if torpolicy.HostIsOnion(parsedURL.Hostname()) {
		return actool.Errorf(guard.TorBlockMessage()), nil
	}
	canonical := &url.URL{
		Scheme:     scheme,
		Host:       parsedURL.Host,
		Path:       parsedURL.Path,
		RawPath:    parsedURL.RawPath,
		ForceQuery: parsedURL.ForceQuery,
		RawQuery:   parsedURL.RawQuery,
		Fragment:   parsedURL.Fragment,
	}
	targetURL := canonical.String()
	// 承認ゲート: 組み立てた後の宛先を、WebFetch の入力として拒否・確認のルールに掛ける
	// （コマンド型が Bash として掛けているのと同じ）。
	gateIn, _ := json.Marshal(map[string]any{"url": targetURL, "method": method})
	if blocked, reason, _ := s.commandGate().PreToolUse(ctx, "WebFetch", gateIn); blocked {
		return actool.Errorf(reason), nil
	}
	var bodyReader io.Reader
	if spec.Body != "" {
		bodyReader = strings.NewReader(renderTemplate(spec.Body, params, identity))
	}
	runCtx, cancel := context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 30000))
	defer cancel()
	req, err := http.NewRequestWithContext(runCtx, method, targetURL, bodyReader)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	for k, v := range spec.Headers {
		req.Header.Set(k, renderTemplate(v, params, identity))
	}
	client := &http.Client{
		Timeout: timeoutOr(spec.TimeoutMs, 30000),
		// 固定の床（Tor の拒否）: 最初の宛先だけでなく、リダイレクト先も送信の前に検査する。
		// 回数の上限は、既定（10 回）と同じにする。
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if torpolicy.HostIsOnion(req.URL.Host) {
				return errors.New(guard.TorBlockMessage())
			}
			// 別のホストは追わない: 検査した宛先とは別の相手に、道具のヘッダーごと届くため。
			if req.URL.Host != via[0].URL.Host {
				return fmt.Errorf("stopped at a redirect to another host (%s)", req.URL.Host)
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}
	// ランナーを使う構成（RFC 0004）では、セッションの通信は記録プロキシだけを通る。セッションの
	// 環境がプロキシを名指ししているのに、記録プロキシとして使えない（CA がない、など）ときは、
	// 道具自身のプロキシや直接の接続に切り替えずに断る。起動時に断る状態なので、ふつうは起きない。
	sessProxy, _ := sessionRecordingProxy(tc)
	if SandboxNet != nil && sessProxy == "" && sessionEnv(tc, "HTTPS_PROXY") != "" {
		return actool.Errorf("this session's recording proxy is not usable, so the HTTP tool sent nothing." + httpToolNoRetry), nil
	}
	// タスクに属さないチャットのセッションか（ランナーを使う構成でだけ、こう名乗る）。
	chatSession := false
	if u, err := url.Parse(sessProxy); err == nil && sessProxy != "" {
		chatSession = u.User.Username() == traffic.ChatProxyUser
	}
	client.Transport = directHTTPToolTransport()
	if tr := s.httpProxyTransport(spec, tc); tr != nil {
		// タスクの認証情報（task-<id>）を持つプロキシは、宛先を許可ルールで判定する。それ以外
		// （ランナーを使わない構成のチャットの記録用プロキシ、道具自身のプロキシ）は判定しないので、
		// ここで見る。ランナーを使う構成のチャットは、記録プロキシが必ず断るので、見ない
		// （見ると、エージェントが決めた名前を、サーバーの側で引くことになる）。
		if pu, _ := tr.Proxy(req); pu != nil && !strings.HasPrefix(pu.User.Username(), "task-") && !chatSession {
			if err := checkProxiedHTTPToolTarget(runCtx, req.URL.Hostname()); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		client.Transport = tr
	}
	resp, err := client.Do(req)
	if err != nil {
		return actool.Errorf("请求失败: " + err.Error()), nil
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	out := map[string]any{"status": resp.StatusCode, "body": string(respBody)}
	b, _ := json.Marshal(out)
	return actool.Text(actool.Capture(tc, string(b))), nil
}

// errHTTPToolProxyUnusable is what an HTTP tool call returns when its proxy cannot be used.
// The agent reads it, like the other errors of the call, so it is not localized.
var errHTTPToolProxyUnusable = errors.New("the proxy address cannot be used; the request was not sent")

// httpProxyTransport builds a Transport for the http tool's proxy config, or nil
// (direct). use_recording_proxy routes through the recording proxy + trusts its CA.
// While the session is recording, the session's own proxy always wins (see sessionRecordingProxy).
func (s *Server) httpProxyTransport(spec httpExec, tc *actool.ToolContext) *http.Transport {
	proxyStr := strings.TrimSpace(spec.Proxy)
	var caFile string
	if p, ca := sessionRecordingProxy(tc); p != "" {
		proxyStr, caFile = p, ca
	} else if spec.UseRecordingProxy {
		if addr := s.m.ProxyAddr(); addr != "" {
			proxyStr = addr // already a URL with its scheme
			caFile = s.m.ProxyCACert()
		}
	}
	if proxyStr == "" {
		return nil
	}
	pu, err := url.Parse(proxyStr)
	if err != nil || pu.Host == "" {
		// A proxy that cannot be used fails the call rather than sending it directly. An address
		// without a host is also the server's "no way out" (RFC 0006: a global proxy that cannot
		// be used); net/http would dial ":80" on this machine for it.
		return &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return nil, errHTTPToolProxyUnusable }}
	}
	tr := &http.Transport{Proxy: http.ProxyURL(pu)}
	if caFile != "" {
		if pem, err := os.ReadFile(caFile); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	return tr
}

// sessionRecordingProxy returns the recording proxy and CA the session's Bash gets (tc.Env), or ""
// when the session is not recording. A task agent's proxy carries the task's credential, so going
// through it holds the call to the task's allow rules (RFC 0002 stage 2); the tool's own proxy
// settings must not route around it. The CA is set only while recording (see agent proxyEnv).
func sessionRecordingProxy(tc *actool.ToolContext) (proxy, ca string) {
	proxy, ca = sessionEnv(tc, "HTTPS_PROXY"), sessionEnv(tc, "SSL_CERT_FILE")
	if proxy == "" || ca == "" {
		return "", ""
	}
	return proxy, ca
}

// sessionEnv returns the value of name in the session's Bash env (tc.Env), or "". The last
// entry wins, as in a process environment.
func sessionEnv(tc *actool.ToolContext, name string) (value string) {
	if tc == nil {
		return ""
	}
	for _, kv := range tc.Env {
		if k, v, _ := strings.Cut(kv, "="); k == name {
			value = v
		}
	}
	return value
}

// ---------- helpers ----------

func identity(s string) string { return s }

// shellQuote single-quotes a value for safe shell interpolation.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// renderTemplate replaces {name} placeholders with each param's rendered value.
func renderTemplate(tmpl string, params map[string]any, quote func(string) string) string {
	out := tmpl
	for k, v := range params {
		out = strings.ReplaceAll(out, "{"+k+"}", quote(valToStr(v)))
	}
	return out
}

// valToStr renders a param value: scalars as-is, arrays/objects as compact JSON.
func valToStr(v any) string {
	if sv, ok := scalarStr(v); ok {
		return sv
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// scalarStr returns (string, true) for scalar values, ("", false) for arrays/objects.
func scalarStr(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return fmt.Sprintf("%t", x), true
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x)), true
		}
		return fmt.Sprintf("%g", x), true
	case nil:
		return "", true
	default:
		return "", false
	}
}
