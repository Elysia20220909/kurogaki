package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
)

// MCP サーバーの環境変数・ヘッダー（mcp_servers.env）の返し方と保存の規則（RFC 0006 第 3 段階）。
// 通知チャネル（notify.MaskConfig・notify.PrepareConfigUpdate）と同じ規則にそろえる。
//
//   - 応答では、値をすべて notify.MaskedValue の伏せ字にする。名前は見せる（どの変数・ヘッダーが
//     設定済みかを画面で見分けるため）。空の値は空のまま返す（隠すものがなく、伏せ字だと値に見える）。
//   - 保存で伏せ字のままの値は、同じ名前の保存値を使う。送られなかった名前は消す（画面は env を
//     まるごと送るので、行を消した変数を消せるようにする。通知の MergeConfig と違う点）。
//     env そのものを送らない更新は、保存値をそのまま使う。
//   - 宛先（転送方式・コマンド・引数・URL）を変えた更新は、保存値を 1 つも持ち出せない。
//     伏せ字の値が残っていれば 400。保存値を新しい宛先へ渡さないため。
//   - 保存値を復号できないときは、env を送らない（または空で送る）更新だけが保存値を保つ。
//     その間に宛先を変える更新は、値を入れ直さない限り 400（鍵が戻ったときに、保存値が新しい
//     宛先へ送られるのを防ぐ）。

var (
	errMCPEnvUnreadable             = locale.T("保存済みの環境変数・ヘッダーを復号できないため、この MCP サーバーにはつなぎませんでした。jwt.key が変わったか、失われた可能性があります。MCP の設定で値を入力し直してください")
	errMCPEnvDestinationChangedFmt  = locale.T("起動方法・宛先（%s）を変えるときは、環境変数・ヘッダー（%s）の値も入力し直してください。保存済みの値は以前の宛先のためのもので、そのまま使うと新しい宛先へ渡すことになります")
	errMCPEnvUnreadableDestination  = locale.T("保存済みの環境変数・ヘッダーを復号できません。起動方法・宛先を変えるときは、値を入力し直してください")
	errMCPEnvMaskedWithoutStoredFmt = locale.T("環境変数・ヘッダー（%s）は伏せ字のままですが、その名前の保存済みの値がありません。値を入力してください")
	errMCPEnvNotObject              = locale.T("環境変数・ヘッダーは、名前と文字列の値の組（JSON のオブジェクト）で送ってください")
	errSSURLChangeNeedsKey          = locale.T("データソースの URL を変えるときは、API Key も入力し直してください。保存済みの API Key は以前の URL のためのものです")
)

// mcpEnvValues decodes an env object. Values that are not strings are kept as
// their JSON text, so that a mask never stands for a value the request could not carry.
func mcpEnvValues(raw json.RawMessage) (map[string]any, error) {
	out := map[string]any{}
	if t := bytes.TrimSpace(raw); len(t) == 0 || string(t) == "null" {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return nil, errors.New(errMCPEnvNotObject)
	}
	return out, nil
}

// maskMCPEnv returns the env with every value masked and the names kept.
func maskMCPEnv(raw json.RawMessage) json.RawMessage {
	env, err := mcpEnvValues(raw)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	out := make(map[string]string, len(env))
	for k, v := range env {
		switch s, ok := v.(string); {
		case ok && s == "":
			out[k] = ""
		case ok:
			out[k] = notify.MaskedValue(s)
		default:
			out[k] = notify.MaskedPrefix
		}
	}
	masked, _ := json.Marshal(out)
	return masked
}

// mcpServerForResponse is the server as the API returns it: a copy whose env is masked.
func mcpServerForResponse(m *db.MCPServer) *db.MCPServer {
	out := *m
	out.Env = maskMCPEnv(m.Env)
	return &out
}

// mcpDestinationChanges names what of the destination incoming changes: which
// program runs (stdio: command and its arguments) or where requests go (http/sse: URL).
func mcpDestinationChanges(current, incoming *db.MCPServer) []string {
	var changed []string
	if incoming.Transport != current.Transport {
		changed = append(changed, "transport")
	}
	if strings.TrimSpace(incoming.Command) != strings.TrimSpace(current.Command) {
		changed = append(changed, "command")
	}
	if !sameStrSlice(jsonStrSlice(incoming.Args), jsonStrSlice(current.Args)) {
		changed = append(changed, "args")
	}
	if strings.TrimSpace(incoming.URL) != strings.TrimSpace(current.URL) {
		changed = append(changed, "url")
	}
	return changed
}

func sameStrSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// storedMCPEnvHolds reports whether the stored env holds anything a new destination
// must not get: a value, or a sealed env this process cannot open.
func storedMCPEnvHolds(current *db.MCPServer) bool {
	return current.EnvUnreadable || envHasValue(current.Env)
}

// prepareMCPSave decides the env a save stores. current is the stored server (nil for a
// new one), incoming what the request brings (Env nil or null: no env sent). It returns
// the env to store, or keepStored when the stored env this process cannot open is to be
// left as it is. An error is an input error: the caller answers 400 with its text, which
// names fields and env names, never a value.
func prepareMCPSave(current, incoming *db.MCPServer) (env json.RawMessage, keepStored bool, err error) {
	sent := len(bytes.TrimSpace(incoming.Env)) > 0 && string(bytes.TrimSpace(incoming.Env)) != "null"
	values, err := mcpEnvValues(incoming.Env)
	if err != nil {
		return nil, false, err
	}
	var masked []string
	for k, v := range values {
		if s, ok := v.(string); ok && notify.IsMasked(s) {
			masked = append(masked, k)
		}
	}
	sort.Strings(masked)

	if current == nil || current.EnvUnreadable {
		// Nothing stored this process can read: a mask stands for nothing.
		if len(masked) > 0 {
			return nil, false, fmt.Errorf(errMCPEnvMaskedWithoutStoredFmt, strings.Join(masked, ", "))
		}
		if current == nil || len(values) > 0 {
			return mcpEnvJSON(values), false, nil
		}
		if len(mcpDestinationChanges(current, incoming)) > 0 {
			return nil, false, errors.New(errMCPEnvUnreadableDestination)
		}
		return nil, true, nil
	}

	stored, err := mcpEnvValues(current.Env)
	if err != nil {
		stored = map[string]any{}
	}
	if changed := mcpDestinationChanges(current, incoming); len(changed) > 0 {
		carried := masked
		if !sent && storedMCPEnvHolds(current) {
			carried = sortedEnvNames(stored)
		}
		if len(carried) > 0 {
			return nil, false, fmt.Errorf(errMCPEnvDestinationChangedFmt, strings.Join(changed, ", "), strings.Join(carried, ", "))
		}
	}
	if !sent {
		return mcpEnvJSON(stored), false, nil
	}
	out := make(map[string]any, len(values))
	var unknown []string
	for k, v := range values {
		if s, ok := v.(string); ok && notify.IsMasked(s) {
			prev, had := stored[k]
			if !had {
				unknown = append(unknown, k)
				continue
			}
			v = prev
		}
		out[k] = v
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, false, fmt.Errorf(errMCPEnvMaskedWithoutStoredFmt, strings.Join(unknown, ", "))
	}
	return mcpEnvJSON(out), false, nil
}

func mcpEnvJSON(env map[string]any) json.RawMessage {
	raw, _ := json.Marshal(env)
	return raw
}

func sortedEnvNames(env map[string]any) []string {
	names := make([]string, 0, len(env))
	for k := range env {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// scopeSentryURLChangeBlocked reports a data-source update that would send the stored
// API key to a new URL: the URL changes, no key comes with it, and a key is stored.
func scopeSentryURLChangeBlocked(current *db.MCPServer, url, apiKey string) bool {
	if apiKey != "" || url == "" || url == strings.TrimSpace(current.URL) {
		return false
	}
	return storedMCPEnvHolds(current)
}

// logMCPEnvMigration reports the run. It names servers and counts, never an env.
func logMCPEnvMigration(res db.MCPEnvMigration, err error) {
	if res.Encrypted > 0 {
		log.Printf(locale.T("[secrets] 平文で保存されていた MCP サーバーの環境変数・ヘッダー %d 件を暗号化しました（RFC 0006）"), res.Encrypted)
	}
	if len(res.Unreadable) > 0 {
		names := make([]string, 0, len(res.Unreadable))
		for _, n := range res.Unreadable {
			names = append(names, strconv.Quote(n))
		}
		log.Printf(locale.T("[secrets] MCP サーバー %s の環境変数・ヘッダーを復号できません。jwt.key が変わったか、失われた可能性があります。このサーバーにはつなぎません。システム → MCP で値を入力し直してください（RFC 0006）"), strings.Join(names, ", "))
	}
	if len(res.Skipped) > 0 {
		names := make([]string, 0, len(res.Skipped))
		for _, n := range res.Skipped {
			names = append(names, strconv.Quote(n))
		}
		log.Printf(locale.T("[secrets] MCP サーバー %s の環境変数・ヘッダーは名前と値の組（JSON のオブジェクト）でないため、暗号化せずに残しました。どこからも使われていない値です。システム → MCP で開いて保存し直すと、空の組として暗号化します（RFC 0006）"), strings.Join(names, ", "))
	}
	if err != nil {
		log.Printf(locale.T("[secrets] MCP サーバーの環境変数・ヘッダーの暗号化を完了できませんでした。平文の行は読めるままで、次の起動でやり直します: %v"), err)
	}
}
