package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/containment/traffic"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// RFC 0006 stage 3 completion:
//   - llm_profiles.proxy masking, destination guard, and startup migration (item 5)
//   - custom HTTP tools.exec headers & proxy masking, destination guard, fail-closed,
//     and startup migration (item 4)

var (
	errProfileProxySealedLooking         = errors.New(locale.T("プロキシの URL に暗号文の接頭辞は指定できません"))
	errCustomToolHeadersDestChangedFmt   = locale.T("HTTP ツールの宛先（URL のスキーム・ホスト）を変えるときは、ヘッダー（%s）の値も入力し直してください。保存済みの値は以前の宛先のためのものです")
	errCustomToolUnreadableHeadersDest   = errors.New(locale.T("保存済みの HTTP ツールヘッダーを復号できません。宛先を変えるときは、ヘッダーを入力し直してください"))
	errCustomToolHeadersMaskedMissingFmt = locale.T("HTTP ツールのヘッダー（%s）は伏せ字のままですが、その名前の保存済みの値がありません。値を入力してください")
	errCustomToolExecReservedKey         = errors.New(locale.T("カスタムツールの exec に予約キー（_sealed_headers / _sealed_proxy）は指定できません"))
	errCustomToolProxySealedLooking      = errors.New(locale.T("HTTP ツールのプロキシ URL に暗号文の接頭辞は指定できません"))
)

// prepareProfileProxySave resolves an incoming llm_profiles.proxy value against the
// stored profile. Masked passwords only survive when the proxy destination
// (scheme, host, port, username) is unchanged; an empty value clears to direct.
func prepareProfileProxySave(stored *db.LLMProfile, incoming string) (resolved string, keepStored bool, err error) {
	incoming = strings.TrimSpace(incoming)
	if secretbox.IsSealed(incoming) {
		return "", false, errProfileProxySealedLooking
	}
	if stored == nil {
		if strings.Contains(incoming, notify.MaskedPrefix) {
			return "", false, errProxyMaskedMisplaced
		}
		if incoming != "" {
			if _, err := traffic.ValidateProxyURL(incoming); err != nil {
				return "", false, errProxyInvalid
			}
		}
		return incoming, false, nil
	}
	resolved, err = resolveProxyUpdate(stored.Proxy, stored.ProxyUnreadable, incoming)
	if err != nil {
		return "", false, err
	}
	if resolved != "" {
		if _, err := traffic.ValidateProxyURL(resolved); err != nil {
			return "", false, errProxyInvalid
		}
	}
	return resolved, false, nil
}

// toolForResponse returns a copy of t safe for HTTP API responses: for HTTP custom
// tools, every non-empty header value is masked (names stay visible) and the proxy
// password is replaced with notify.MaskedPrefix.
func toolForResponse(t *db.Tool) *db.Tool {
	if t == nil {
		return nil
	}
	out := *t
	if t.Kind != "http" || len(bytes.TrimSpace(t.Exec)) == 0 {
		return &out
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(t.Exec, &obj) != nil || obj == nil {
		return &out
	}
	changed := false
	if rawH, ok := obj["headers"]; ok {
		var hdrs map[string]string
		if json.Unmarshal(rawH, &hdrs) == nil && len(hdrs) > 0 {
			masked := make(map[string]string, len(hdrs))
			for k, v := range hdrs {
				if v == "" {
					masked[k] = ""
				} else {
					masked[k] = notify.MaskedValue(v)
				}
			}
			obj["headers"], _ = json.Marshal(masked)
			changed = true
		}
	}
	if rawP, ok := obj["proxy"]; ok {
		var p string
		if json.Unmarshal(rawP, &p) == nil && strings.TrimSpace(p) != "" {
			obj["proxy"], _ = json.Marshal(maskProxyURL(p))
			changed = true
		}
	}
	if changed {
		if b, err := json.Marshal(obj); err == nil {
			out.Exec = json.RawMessage(b)
		}
	}
	return &out
}

var reTemplatePlaceholder = regexp.MustCompile(`\{[^{}]*\}`)

// parseHTTPToolEndpoint extracts scheme and host (lowercased) from an HTTP tool URL
// template, tolerating {param} placeholders in path/query/host.
func parseHTTPToolEndpoint(raw string) (scheme, host string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", false
	}
	// Replace template placeholders with deterministic literal tokens so net/url parses cleanly.
	sanitized := reTemplatePlaceholder.ReplaceAllString(s, "placeholder")
	u, err := url.Parse(sanitized)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", false
	}
	return strings.ToLower(u.Scheme), strings.ToLower(u.Host), true
}

// sameHTTPToolDestination reports whether two HTTP tool URL templates target the
// exact same scheme and host (including port). If either URL cannot be parsed, it
// falls back to strict trimmed string equality so secrets cannot leak on malformed URLs.
func sameHTTPToolDestination(a, b string) bool {
	sa, ha, oka := parseHTTPToolEndpoint(a)
	sb, hb, okb := parseHTTPToolEndpoint(b)
	if !oka || !okb {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	return sa == sb && ha == hb
}

// prepareCustomToolExecSave validates and resolves masked headers and proxy URLs
// for HTTP custom tools before persistence (RFC 0006, stage 3, item 4).
func prepareCustomToolExecSave(existing *db.Tool, kind string, incoming json.RawMessage) (out json.RawMessage, keepHeaders bool, keepProxy bool, err error) {
	if kind != "http" {
		return incoming, false, false, nil
	}
	trimmed := bytes.TrimSpace(incoming)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return incoming, false, false, nil
	}
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawObj); err != nil || rawObj == nil {
		return incoming, false, false, nil
	}
	if _, has := rawObj["_sealed_headers"]; has {
		return nil, false, false, errCustomToolExecReservedKey
	}
	if _, has := rawObj["_sealed_proxy"]; has {
		return nil, false, false, errCustomToolExecReservedKey
	}

	var inSpec httpExec
	if err := json.Unmarshal(trimmed, &inSpec); err != nil {
		return incoming, false, false, nil
	}
	var exSpec httpExec
	hasExistingHTTP := existing != nil && existing.Kind == "http"
	if hasExistingHTTP {
		_ = json.Unmarshal(existing.Exec, &exSpec)
	}

	// 1. Headers resolution & destination guard.
	var maskedHdrs []string
	for k, v := range inSpec.Headers {
		if notify.IsMasked(v) {
			maskedHdrs = append(maskedHdrs, k)
		}
	}
	sort.Strings(maskedHdrs)

	if len(maskedHdrs) > 0 {
		if !hasExistingHTTP || existing.HeadersUnreadable {
			return nil, false, false, fmt.Errorf(errCustomToolHeadersMaskedMissingFmt, strings.Join(maskedHdrs, ", "))
		}
		if !sameHTTPToolDestination(exSpec.URL, inSpec.URL) {
			return nil, false, false, fmt.Errorf(errCustomToolHeadersDestChangedFmt, strings.Join(maskedHdrs, ", "))
		}
		var missing []string
		resolvedHeaders := make(map[string]string, len(inSpec.Headers))
		for k, v := range inSpec.Headers {
			if notify.IsMasked(v) {
				prev, ok := exSpec.Headers[k]
				if !ok {
					missing = append(missing, k)
					continue
				}
				resolvedHeaders[k] = prev
			} else {
				resolvedHeaders[k] = v
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			return nil, false, false, fmt.Errorf(errCustomToolHeadersMaskedMissingFmt, strings.Join(missing, ", "))
		}
		rawObj["headers"], _ = json.Marshal(resolvedHeaders)
	} else if hasExistingHTTP && existing.HeadersUnreadable && len(inSpec.Headers) == 0 {
		if !sameHTTPToolDestination(exSpec.URL, inSpec.URL) {
			return nil, false, false, errCustomToolUnreadableHeadersDest
		}
		keepHeaders = true
	}

	// 2. Proxy resolution & destination guard.
	inProxy := strings.TrimSpace(inSpec.Proxy)
	if secretbox.IsSealed(inProxy) {
		return nil, false, false, errCustomToolProxySealedLooking
	}
	var resolvedProxy string
	if hasExistingHTTP {
		resolvedProxy, err = resolveProxyUpdate(exSpec.Proxy, existing.ProxyUnreadable, inProxy)
		if err != nil {
			return nil, false, false, err
		}
	} else {
		if strings.Contains(inProxy, notify.MaskedPrefix) {
			return nil, false, false, errProxyMaskedMisplaced
		}
		resolvedProxy = inProxy
	}
	if resolvedProxy != "" {
		if _, err := traffic.ValidateProxyURL(resolvedProxy); err != nil {
			return nil, false, false, errors.New(errCustomToolProxyInvalid)
		}
		rawObj["proxy"], _ = json.Marshal(resolvedProxy)
	} else if _, hadProxyKey := rawObj["proxy"]; hadProxyKey {
		rawObj["proxy"] = json.RawMessage(`""`)
	}

	marshaled, err := json.Marshal(rawObj)
	if err != nil {
		return nil, false, false, err
	}
	return json.RawMessage(marshaled), keepHeaders, keepProxy, nil
}

func logProfileProxyMigration(res db.ProfileProxyMigration, err error) {
	if res.Encrypted > 0 {
		log.Printf(locale.T("[secrets] 平文で保存されていた LLM プロキシ %d 件を暗号化しました（RFC 0006）"), res.Encrypted)
	}
	if len(res.Unreadable) > 0 {
		names := make([]string, 0, len(res.Unreadable))
		for _, n := range res.Unreadable {
			names = append(names, strconv.Quote(n))
		}
		log.Printf(locale.T("[secrets] LLM 設定 %s のプロキシを復号できません。jwt.key が変わったか、失われた可能性があります。直接接続には落とさず停止します。システム → LLM 設定でプロキシを入力し直してください（RFC 0006）"), strings.Join(names, ", "))
	}
	if err != nil {
		log.Printf(locale.T("[secrets] LLM プロキシの暗号化を完了できませんでした。平文の行は読めるままで、次の起動でやり直します: %v"), err)
	}
}

func logToolSecretMigration(res db.ToolSecretMigration, err error) {
	if res.Encrypted > 0 {
		log.Printf(locale.T("[secrets] 平文で保存されていたカスタム HTTP ツールの秘密 %d 件を暗号化しました（RFC 0006）"), res.Encrypted)
	}
	if len(res.Unreadable) > 0 {
		names := make([]string, 0, len(res.Unreadable))
		for _, n := range res.Unreadable {
			names = append(names, strconv.Quote(n))
		}
		log.Printf(locale.T("[secrets] カスタム HTTP ツール %s のヘッダーまたはプロキシを復号できません。jwt.key が変わったか、失われた可能性があります。これらのツールは呼び出しを停止します。システム → ツールで値を入力し直してください（RFC 0006）"), strings.Join(names, ", "))
	}
	if err != nil {
		log.Printf(locale.T("[secrets] カスタム HTTP ツールの秘密の暗号化を完了できませんでした。平文の行は読めるままで、次の起動でやり直します: %v"), err)
	}
}
