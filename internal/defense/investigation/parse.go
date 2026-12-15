package investigation

import (
	"bufio"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

var ErrInvalid = errors.New(locale.T("侵害調査の入力が正しくありません"))
var fieldName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`)
var hostName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

// Warning texts that other packages match verbatim (securitysource rewrites them
// for Splunk-sourced evidence), so both sides must share one definition.
var (
	WarnCoverageUnconfirmed = locale.T("調査時間・対象の全検索結果を漏れなく収集したという確認がありません。")
	WarnUploaderScope       = locale.T("ファイルの出所・検索範囲は、アップロードした方の確認に依存します。元システムの検索条件とファイルを保管してください。")
)

func invalid(s string) error { return fmt.Errorf("%w: %s", ErrInvalid, s) }
func ValidateScope(s Scope, now time.Time) error {
	if s.Target != strings.TrimSpace(s.Target) || strings.ContainsAny(s.Target, "/?#@\\\r\n\t ") {
		return invalid(locale.T("対象は URL パスを含めず、ホスト名または ホスト:ポート で入力してください"))
	}
	if _, _, ok := targetParts(s.Target); !ok {
		return invalid(locale.T("対象のホスト・ポートを確認してください"))
	}
	if len(s.PathPrefix) > 2048 || (s.PathPrefix != "" && (!strings.HasPrefix(s.PathPrefix, "/") || strings.ContainsAny(s.PathPrefix, "?#%\\\r\n\t\x00"))) {
		return invalid(locale.T("パス範囲は、/ で始まるデコード済みのパスで入力してください（クエリ・フラグメントは除く）"))
	}
	if !utf8.ValidString(s.PathPrefix) {
		return invalid(locale.T("パスは UTF-8 である必要があります"))
	}
	if s.Start.IsZero() || !s.End.After(s.Start) || s.End.Sub(s.Start) > 31*24*time.Hour || s.End.After(now) {
		return invalid(locale.T("調査期間は、過去の開始・終了時刻で最大 31 日です"))
	}
	return nil
}
func ValidateMapping(m Mapping) error {
	if m.Timestamp == "" {
		return invalid(locale.T("時刻フィールドのマッピングが必要です"))
	}
	seen := map[string]bool{}
	for _, f := range []string{m.Timestamp, m.EventID, m.Target, m.Path, m.SourceIP, m.User, m.Session, m.Action, m.Status, m.Bytes, m.VerificationID, m.EventKind, m.ResponseComplete} {
		if f == "" {
			continue
		}
		if !fieldName.MatchString(f) {
			return invalid(locale.T("フィールド名は、英字・数字・アンダースコア・ドット・ハイフンで 128 文字以内にしてください"))
		}
		if seen[f] {
			return invalid(locale.T("意味の異なるフィールドを、同じ元フィールドにマッピングすることはできません"))
		}
		seen[f] = true
	}
	return nil
}
func targetParts(value string) (string, string, bool) {
	if strings.ContainsAny(value, "\r\n\t \\") || len(value) > 1024 {
		return "", "", false
	}
	u, err := url.Parse("//" + value)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", "", false
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	p := u.Port()
	if net.ParseIP(h) == nil && (!hostName.MatchString(h) || strings.Contains(h, "..")) {
		return "", "", false
	}
	if p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return "", "", false
		}
		p = strconv.Itoa(n)
	}
	if strings.HasSuffix(value, ":") {
		return "", "", false
	}
	return h, p, true
}

// MatchTarget accepts a host/authority or HTTP(S) URL in an event. An explicit
// scope port must also be present (or implied by an event URL's scheme).
func MatchTarget(eventTarget, scopeTarget string) bool {
	h, p, ok := targetParts(scopeTarget)
	if !ok {
		return false
	}
	eh, ep, eok := eventTargetParts(eventTarget)
	return eok && eh == h && (p == "" || ep == p)
}
func eventTargetParts(eventTarget string) (string, string, bool) {
	v := strings.TrimSpace(eventTarget)
	scheme := ""
	if strings.Contains(v, "://") {
		u, e := url.Parse(v)
		if e != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return "", "", false
		}
		v = u.Host
		scheme = u.Scheme
	}
	eh, ep, eok := targetParts(v)
	if !eok {
		return "", "", false
	}
	if ep == "" {
		if scheme == "http" {
			ep = "80"
		}
		if scheme == "https" {
			ep = "443"
		}
	}
	return eh, ep, true
}
func normalizedPath(path string) (string, bool) {
	if i := strings.Index(path, "://"); i >= 0 && !strings.ContainsAny(path[:i], "/?#") {
		u, e := url.Parse(path)
		if e != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return "", false
		}
		path = u.EscapedPath()
	}
	path = strings.SplitN(strings.SplitN(path, "?", 2)[0], "#", 2)[0]
	p, e := url.PathUnescape(path)
	if e != nil || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n") {
		return "", false
	}
	return p, true
}
func MatchPath(path, prefix string) bool {
	p, ok := normalizedPath(path)
	if !ok {
		return false
	}
	prefix = strings.TrimRight(prefix, "/")
	return prefix == "" || p == prefix || strings.HasPrefix(p, prefix+"/")
}

// ParseFiles keeps original bytes and stable file+row references. Invalid rows
// cannot silently turn a search into "not observed"; limits are explicit errors
// or mark the selected collection incomplete.
func ParseFiles(files []InputFile, s Scope, m Mapping, coverageConfirmed, targetScopeConfirmed bool, knownVerificationIDs []string) (Collection, error) {
	out := Collection{SourceKind: "file", CollectedAt: time.Now().UTC(), Scope: s, Mapping: m, CoverageConfirmed: coverageConfirmed, TargetScopeConfirmed: targetScopeConfirmed, Events: []Event{}, Files: []FileEvidence{}, Complete: coverageConfirmed, Warnings: []string{}}
	if err := ValidateScope(s, out.CollectedAt); err != nil {
		return out, err
	}
	if err := ValidateMapping(m); err != nil {
		return out, err
	}
	if len(files) < 1 || len(files) > 20 {
		return out, invalid(locale.T("ファイルは 1〜20 個選択してください"))
	}
	if !coverageConfirmed {
		out.Warnings = append(out.Warnings, WarnCoverageUnconfirmed)
	}
	out.Warnings = append(out.Warnings, WarnUploaderScope)
	known := map[string]bool{}
	for _, id := range knownVerificationIDs {
		if id != "" {
			known[strings.ToLower(id)] = true
		}
	}
	total := 0
	ambiguousSources := 0
	names := map[string]bool{}
	hashes := map[string]bool{}
	warn := func(message string) {
		out.Complete = false
		if len(out.Warnings) < 25 {
			out.Warnings = append(out.Warnings, message)
		}
	}
	bad := func(file string, line int, reason string) {
		out.Stats.InvalidEvents++
		warn(fmt.Sprintf("%s:%d %s", file, line, reason))
	}
	for _, f := range files {
		total += len(f.Content)
		if total > MaxUploadBytes {
			return out, invalid(locale.T("ファイル原文の合計は 8 MiB 以下である必要があります"))
		}
		if strings.TrimSpace(f.Name) == "" || len(f.Name) > 255 || !utf8.ValidString(f.Name) || strings.ContainsAny(f.Name, "\x00\r\n") {
			return out, invalid(locale.T("ファイル名を確認してください"))
		}
		if names[f.Name] {
			return out, invalid(locale.T("同じ名前のファイルを重複して選択することはできません"))
		}
		names[f.Name] = true
		if !utf8.ValidString(f.Content) || strings.ContainsRune(f.Content, 0) {
			return out, invalid(locale.T("ファイルは、NUL 文字を含まない UTF-8 テキストである必要があります"))
		}
		sum := sha256.Sum256([]byte(f.Content))
		hash := hex.EncodeToString(sum[:])
		if hashes[hash] && strings.TrimSpace(f.Content) != "" {
			return out, invalid(locale.T("同一の原文ファイルが重複しています"))
		}
		hashes[hash] = true
		fe := FileEvidence{Name: f.Name, SHA256: hash, Bytes: len(f.Content), Content: f.Content}
		err := readRows(f, func(fields map[string]any, raw string, line int) error {
			fe.Rows++
			out.Stats.TotalRows++
			if out.Stats.TotalRows > MaxRows {
				return invalid(locale.T("ファイルのイベント合計は 10000 件以下である必要があります"))
			}
			// Splunk _raw is evidence, never instructions. A JSON object inside it
			// can supply missing extracted fields, with the same strict parser.
			var fallback map[string]any
			if rawValue, ok := fields["_raw"].(string); ok && strings.HasPrefix(strings.TrimSpace(rawValue), "{") {
				var er error
				fallback, er = decodeObject(rawValue)
				if er != nil {
					bad(f.Name, line, locale.T("_raw JSON を解釈できません: ")+er.Error())
					return nil
				}
			}
			get := func(key string) any {
				if key == "" {
					return nil
				}
				if v, ok := lookup(fields, key); ok {
					return v
				}
				v, _ := lookup(fallback, key)
				return v
			}
			when, er := parseTime(get(m.Timestamp))
			if er != nil {
				bad(f.Name, line, locale.T("時刻フィールドを RFC 3339 または Unix 秒として解釈できません"))
				return nil
			}
			if when.Before(s.Start) || !when.Before(s.End) {
				out.Stats.OutsideWindow++
				return nil
			}
			target, ok := textField(get(m.Target))
			if !ok {
				bad(f.Name, line, locale.T("対象フィールドが文字列ではありません"))
				return nil
			}
			if target == "" {
				out.Stats.MissingTarget++
				if !targetScopeConfirmed {
					bad(f.Name, line, locale.T("対象フィールドがなく、該当資産のみをエクスポートしたという確認もありません"))
					return nil
				}
			} else {
				if _, _, valid := eventTargetParts(target); !valid {
					bad(f.Name, line, locale.T("対象のホスト・URL 形式を解釈できません"))
					return nil
				}
				if !MatchTarget(target, s.Target) {
					out.Stats.UnrelatedTarget++
					return nil
				}
			}
			path, ok := textField(get(m.Path))
			if !ok {
				bad(f.Name, line, locale.T("リクエストパスが文字列ではありません"))
				return nil
			}
			if path == "" && s.PathPrefix != "" {
				bad(f.Name, line, locale.T("パス範囲の確認に必要なリクエストパスがありません"))
				return nil
			}
			if path != "" {
				if _, valid := normalizedPath(path); !valid {
					bad(f.Name, line, locale.T("リクエストパスを解釈できません"))
					return nil
				}
				if !MatchPath(path, s.PathPrefix) {
					out.Stats.UnrelatedPath++
					return nil
				}
			}
			fieldsText := []string{m.EventID, m.SourceIP, m.User, m.Session, m.Action, m.Status, m.VerificationID, m.EventKind}
			values := make([]string, len(fieldsText))
			for i, key := range fieldsText {
				values[i], ok = scalar(get(key))
				if !ok || len(values[i]) > 4096 {
					bad(f.Name, line, locale.T("任意フィールド ")+key+locale.T(" の値を解釈できません"))
					return nil
				}
			}
			ref := fmt.Sprintf("%s:%d", hash, fe.Rows)
			id := values[0]
			if id == "" {
				id = ref
			}
			st, stOK := textField(fields["sourcetype"])
			src, sourceAmbiguous, srcOK := sourceMetadata(fields["source"])
			host, hostOK := textField(fields["host"])
			index, indexOK := textField(fields["index"])
			if !stOK || !srcOK || !hostOK || !indexOK {
				bad(f.Name, line, locale.T("ログ出所のメタデータが文字列ではありません"))
				return nil
			}
			sourceKey, _ := json.Marshal([]string{f.Name, st, src, host, index})
			if sourceAmbiguous {
				// JSON payloads can also have a source key. Splunk may merge it
				// with indexed metadata. Keep the scoped event and every raw
				// value, but never pick one origin or join these records as a flow.
				sourceKey, _ = json.Marshal([]string{f.Name, st, src, host, index, ref})
			}
			source := string(sourceKey)
			e := Event{Ref: ref, ID: id, Timestamp: when, Target: target, Path: path, SourceIP: values[1], User: values[2], Session: values[3], Action: values[4], Status: values[5], VerificationID: values[6], EventKind: strings.ToLower(values[7]), FileName: f.Name, Source: source, Line: line, Raw: raw}
			e.SourceAmbiguous = sourceAmbiguous
			if b := get(m.Bytes); b != nil && b != "" {
				bv, valid := scalar(b)
				n, er := strconv.ParseInt(bv, 10, 64)
				if !valid || er != nil || n < 0 {
					bad(f.Name, line, locale.T("送信バイト数フィールドが非負の整数ではありません"))
					return nil
				}
				e.Bytes = &n
			}
			if b := get(m.ResponseComplete); b != nil && b != "" {
				var val bool
				switch v := b.(type) {
				case bool:
					val = v
				case string:
					var er error
					val, er = strconv.ParseBool(v)
					if er != nil {
						bad(f.Name, line, locale.T("応答完了フィールドを真偽値として解釈できません"))
						return nil
					}
				default:
					bad(f.Name, line, locale.T("応答完了フィールドを真偽値として解釈できません"))
					return nil
				}
				e.ResponseComplete = &val
			}
			if e.VerificationID != "" {
				if known[strings.ToLower(e.VerificationID)] {
					e.KnownLiminwall = true
					out.Stats.KnownLiminwall++
				} else {
					out.Stats.UnrecognizedMarkers++
				}
			}
			if len(out.Events) >= MaxEvents {
				out.Stats.Truncated++
				out.Complete = false
				return nil
			}
			out.Events = append(out.Events, e)
			out.Stats.Selected++
			if sourceAmbiguous {
				ambiguousSources++
			}
			return nil
		})
		if err != nil {
			return out, fmt.Errorf("%w (%s)", err, f.Name)
		}
		out.Files = append(out.Files, fe)
	}
	if out.Stats.Truncated > 0 {
		warn(fmt.Sprintf(locale.T("選択イベントの上限 2000 件を超えたため、%d 件は分析に含まれていません。期間やパスを絞って再収集してください。"), out.Stats.Truncated))
	}
	if ambiguousSources > 0 {
		out.Complete = false
		out.Warnings = append(out.Warnings, fmt.Sprintf(locale.T("イベント %d 件の source フィールドに、異なる出所の値があります。元データと個別の行動は保持しましたが、同一出所のリクエストフローの関連付けからは除外しました。Splunk のメタデータと JSON 内部の source フィールドを区別して確認してください。"), ambiguousSources))
	}
	if out.Stats.MissingTarget > 0 && targetScopeConfirmed {
		out.Warnings = append(out.Warnings, locale.T("対象フィールドのないイベントには、アップロードした方が確認した資産範囲を使用します。イベント自体で資産が検証されたわけではありません。"))
	}
	if out.Stats.UnrecognizedMarkers > 0 {
		out.Warnings = append(out.Warnings, locale.T("既知の Liminwall 実行と一致しない検証マーカーがあります。マーカーだけを理由に点検トラフィックから除外してはいません。"))
	}
	return out, nil
}

func scalar(v any) (string, bool) {
	switch x := v.(type) {
	case nil:
		return "", true
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	default:
		return "", false
	}
}
func textField(v any) (string, bool) {
	if v == nil {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}

// Only provenance source metadata admits a bounded string array. Scope,
// identity, action and time fields remain strictly scalar. Equal duplicates
// have one unambiguous value; conflicting values are preserved, never chosen.
func sourceMetadata(v any) (string, bool, bool) {
	if s, ok := textField(v); ok {
		return s, false, true
	}
	values, ok := v.([]any)
	if !ok || len(values) == 0 || len(values) > 32 {
		return "", false, false
	}
	unique := []string{}
	seen := map[string]bool{}
	for _, value := range values {
		s, valid := value.(string)
		if !valid || len(s) > 4096 {
			return "", false, false
		}
		if !seen[s] {
			unique = append(unique, s)
			seen[s] = true
		}
	}
	if len(unique) == 1 {
		return unique[0], false, true
	}
	b, _ := json.Marshal(unique)
	return string(b), true, true
}
func lookup(m map[string]any, key string) (any, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	var v any = m
	for _, p := range strings.Split(key, ".") {
		mm, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		v, ok = mm[p]
		if !ok {
			return nil, false
		}
	}
	return v, true
}
func parseTime(v any) (time.Time, error) {
	s, ok := scalar(v)
	if !ok || s == "" {
		return time.Time{}, errors.New("missing")
	}
	// Splunk export is explicitly requested with a numeric offset (%z). Do not
	// guess the offset of default export timezone abbreviations such as CST.
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999-0700"} {
		if t, e := time.Parse(layout, s); e == nil {
			return t.UTC(), nil
		}
	}
	n, e := strconv.ParseFloat(s, 64)
	if e != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 253402300799 {
		return time.Time{}, errors.New("timestamp")
	}
	whole, frac := math.Modf(n)
	return time.Unix(int64(whole), int64(frac*1e9)).UTC(), nil
}

func readRows(f InputFile, visit func(map[string]any, string, int) error) error {
	content := strings.TrimPrefix(f.Content, "\ufeff")
	trim := strings.TrimSpace(content)
	if strings.HasSuffix(strings.ToLower(f.Name), ".csv") {
		r := csv.NewReader(strings.NewReader(content))
		header, e := r.Read()
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return invalid(locale.T("CSV ヘッダーを読み取れません"))
		}
		seen := map[string]bool{}
		for _, h := range header {
			if h == "" || seen[h] {
				return invalid(locale.T("CSV ヘッダーに、空のフィールドまたは重複したフィールドがあります"))
			}
			seen[h] = true
		}
		for {
			start := r.InputOffset()
			row, e := r.Read()
			if e == io.EOF {
				return nil
			}
			if e != nil {
				return invalid(locale.T("CSV の行形式が正しくありません"))
			}
			end := r.InputOffset()
			if end-start > MaxRecordBytes {
				return invalid(locale.T("イベント 1 件は 128 KiB 以下である必要があります"))
			}
			line, _ := r.FieldPos(0)
			fields := map[string]any{}
			for i, v := range row {
				fields[header[i]] = v
			}
			if e = visit(fields, content[start:end], line); e != nil {
				return e
			}
		}
	}
	if strings.HasPrefix(trim, "[") {
		d := json.NewDecoder(strings.NewReader(content))
		d.UseNumber()
		if _, e := d.Token(); e != nil {
			return invalid(locale.T("JSON 配列を読み取れません"))
		}
		for d.More() {
			start := d.InputOffset()
			var raw json.RawMessage
			if e := d.Decode(&raw); e != nil {
				return invalid(locale.T("JSON 配列の項目が正しくありません"))
			}
			if len(raw) > MaxRecordBytes {
				return invalid(locale.T("イベント 1 件は 128 KiB 以下である必要があります"))
			}
			fields, e := decodeObject(string(raw))
			if e != nil {
				return invalid(e.Error())
			}
			prefix := content[:start]
			line := strings.Count(prefix, "\n") + 1
			between := content[start:d.InputOffset()]
			i := strings.Index(between, "{")
			if i >= 0 {
				line += strings.Count(between[:i], "\n")
			}
			if e = visit(fields, string(raw), line); e != nil {
				return e
			}
		}
		if _, e := d.Token(); e != nil {
			return invalid(locale.T("JSON 配列が閉じられていません"))
		}
		var extra any
		if e := d.Decode(&extra); e != io.EOF {
			return invalid(locale.T("JSON 配列の後ろに余分な内容があります"))
		}
		return nil
	}
	// A formatted single JSON object is accepted as one record. JSONL remains
	// line-oriented so file/line evidence refers to the actual original row.
	if strings.HasPrefix(trim, "{") {
		if fields, e := decodeObject(trim); e == nil {
			if len(trim) > MaxRecordBytes {
				return invalid(locale.T("イベント 1 件は 128 KiB 以下である必要があります"))
			}
			line := strings.Count(content[:strings.Index(content, "{")], "\n") + 1
			return visit(fields, trim, line)
		}
	}
	scan := bufio.NewScanner(strings.NewReader(content))
	scan.Buffer(make([]byte, 4096), MaxRecordBytes+1)
	line := 0
	for scan.Scan() {
		line++
		raw := scan.Text()
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if len(raw) > MaxRecordBytes {
			return invalid(locale.T("イベント 1 件は 128 KiB 以下である必要があります"))
		}
		fields, e := decodeObject(raw)
		if e != nil {
			return invalid(fmt.Sprintf(locale.T("%d 行目の JSON 形式エラー: %s"), line, e.Error()))
		}
		if e = visit(fields, raw, line); e != nil {
			return e
		}
	}
	if scan.Err() != nil {
		return invalid(locale.T("イベント 1 件は 128 KiB 以下である必要があります"))
	}
	return nil
}
func decodeObject(s string) (map[string]any, error) {
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	v, e := decodeValue(d, 0)
	if e != nil {
		return nil, e
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New(locale.T("イベントは JSON オブジェクトである必要があります"))
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, errors.New(locale.T("JSON オブジェクトの後ろに余分な内容があります"))
	}
	return m, nil
}
func decodeValue(d *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New(locale.T("JSON のネストの深さは 64 段階以下である必要があります"))
	}
	t, e := d.Token()
	if e != nil {
		return nil, errors.New(locale.T("JSON の構文を解釈できません"))
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return t, nil
	}
	switch delim {
	case '{':
		m := map[string]any{}
		for d.More() {
			kt, e := d.Token()
			if e != nil {
				return nil, e
			}
			key, ok := kt.(string)
			if !ok {
				return nil, errors.New(locale.T("JSON のフィールド名が正しくありません"))
			}
			if _, exists := m[key]; exists {
				return nil, errors.New(locale.T("重複した JSON フィールドがあります: ") + key)
			}
			v, e := decodeValue(d, depth+1)
			if e != nil {
				return nil, e
			}
			m[key] = v
		}
		_, e = d.Token()
		return m, e
	case '[':
		a := []any{}
		for d.More() {
			v, e := decodeValue(d, depth+1)
			if e != nil {
				return nil, e
			}
			a = append(a, v)
		}
		_, e = d.Token()
		return a, e
	default:
		return nil, errors.New(locale.T("JSON の区切り文字が正しくありません"))
	}
}
