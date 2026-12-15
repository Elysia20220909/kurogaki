package securitysource

import (
	"bufio"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

const (
	MaxUploadBytes         = 4 << 20
	MaxUploadRecordBytes   = 128 << 10
	MaxUploadRows          = 5000
	MaxUploadEventsPerKind = 200
)

type FileConfig struct {
	Label            string `json:"label"`
	TimestampField   string `json:"timestamp_field"`
	CorrelationField string `json:"correlation_field"`
	ActionField      string `json:"action_field"`
	EventIDField     string `json:"event_id_field"`
}

type UploadFile struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

type FileUpload struct {
	AuditFile        UploadFile  `json:"audit_file"`
	AlertFile        *UploadFile `json:"alert_file"`
	NoAlerts         bool        `json:"no_alerts"`
	CoverageStart    time.Time   `json:"coverage_start"`
	CoverageEnd      time.Time   `json:"coverage_end"`
	CoverageComplete bool        `json:"coverage_complete"`
}

type Diagnostic struct {
	Code           string   `json:"code"`
	Certainty      string   `json:"certainty"`
	Message        string   `json:"message"`
	Recommendation string   `json:"recommendation"`
	EventIDs       []string `json:"event_ids,omitempty"`
	FileName       string   `json:"file_name,omitempty"`
	Line           int      `json:"line,omitempty"`
}

type UploadedFileEvidence struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	SHA256  string `json:"sha256"`
	Bytes   int    `json:"bytes"`
	Content string `json:"content"`
	Rows    int    `json:"rows"`
}

type UploadStats struct {
	TotalRows       int `json:"total_rows"`
	Matched         int `json:"matched"`
	Unrelated       int `json:"unrelated"`
	OutsideWindow   int `json:"outside_window"`
	InvalidEvents   int `json:"invalid_events"`
	DuplicateEvents int `json:"duplicate_events"`
	Truncated       int `json:"truncated"`
}

type UploadProvenance struct {
	Config           FileConfig             `json:"config"`
	Files            []UploadedFileEvidence `json:"files"`
	CoverageComplete bool                   `json:"coverage_complete"`
	NoAlerts         bool                   `json:"no_alerts"`
	Stats            UploadStats            `json:"stats"`
}

func uploadInvalid(message string) error { return fmt.Errorf("%w: %s", ErrInvalid, message) }

func ValidateFileConfig(c FileConfig) (FileConfig, error) {
	c.Label = strings.TrimSpace(c.Label)
	if !utf8.ValidString(c.Label) || strings.ContainsRune(c.Label, 0) || utf8.RuneCountInString(c.Label) < 1 || utf8.RuneCountInString(c.Label) > 120 {
		return c, uploadInvalid(locale.T("ファイル証跡の名前は 1〜120 文字で入力してください"))
	}
	fields := []struct {
		value    *string
		fallback string
	}{
		{&c.TimestampField, "timestamp"}, {&c.CorrelationField, "liminwall_verification_id"},
		{&c.ActionField, "action"}, {&c.EventIDField, "id"},
	}
	seen := map[string]bool{}
	for _, item := range fields {
		*item.value = strings.TrimSpace(*item.value)
		if *item.value == "" {
			*item.value = item.fallback
		}
		if !fieldName.MatchString(*item.value) {
			return c, uploadInvalid(locale.T("フィールド名は、英字・数字・アンダースコア・ドット・ハイフンを使って 128 文字以内で入力してください"))
		}
		if seen[*item.value] {
			return c, uploadInvalid(locale.T("時刻・実行 UUID・措置・イベント ID は、それぞれ別のフィールドにマッピングしてください"))
		}
		seen[*item.value] = true
	}
	return c, nil
}

// ParseUpload treats names and contents only as data. It never opens a path,
// fetches a URL, evaluates a query, or sends log contents to another service.
// Dotted keys use the same literal-key-first lookup as the SIEM connector.
func ParseUpload(c FileConfig, in FileUpload, q Query) (*Evidence, error) {
	c, err := ValidateFileConfig(c)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if !correlationName.MatchString(q.CorrelationID) || q.Start.IsZero() || !q.End.After(q.Start) || q.End.Sub(q.Start) > 24*time.Hour || q.End.After(now.Add(5*time.Second)) {
		return nil, uploadInvalid(locale.T("実行識別子と検索時間の範囲を確認してください（最大 24 時間）"))
	}
	if in.CoverageStart.IsZero() || !in.CoverageEnd.After(in.CoverageStart) || in.CoverageEnd.Sub(in.CoverageStart) > 24*time.Hour || in.CoverageEnd.After(now) {
		return nil, uploadInvalid(locale.T("ファイルの収集区間は、過去の開始・終了時刻で指定してください（最大 24 時間）"))
	}
	if in.AlertFile != nil && in.NoAlerts {
		return nil, uploadInvalid(locale.T("アラートファイルのアップロードと「アラートなし」の確認のうち、どちらか一方のみ選択してください"))
	}
	total := len(in.AuditFile.Content)
	if in.AlertFile != nil {
		total += len(in.AlertFile.Content)
	}
	if total > MaxUploadBytes {
		return nil, uploadInvalid(locale.T("アップロードファイルの原文の合計は 4 MiB 以下である必要があります"))
	}
	out := &Evidence{Events: []Event{}, Complete: true, CollectedAt: now, WindowStart: in.CoverageStart.UTC(), WindowEnd: in.CoverageEnd.UTC(), Warnings: []string{}, Diagnostics: []Diagnostic{},
		Upload: &UploadProvenance{Config: c, Files: []UploadedFileEvidence{}, CoverageComplete: in.CoverageComplete, NoAlerts: in.NoAlerts}}
	diagnostic := func(code, message, recommendation string, incomplete bool) {
		out.Diagnostics = append(out.Diagnostics, Diagnostic{Code: code, Certainty: "observed", Message: message, Recommendation: recommendation})
		if incomplete {
			out.Complete = false
			out.Warnings = append(out.Warnings, message)
		}
	}
	if !in.CoverageComplete {
		diagnostic("upload_coverage_unconfirmed", locale.T("アップロードされたログの収集範囲が完全かどうか、確認できていません"), locale.T("該当する時間区間の監査・アラートの検索結果を、漏れなくエクスポートしたかを確認してください"), true)
	}
	if in.CoverageStart.After(q.Start) || in.CoverageEnd.Before(q.End) {
		diagnostic("upload_window_incomplete", locale.T("ファイルの収集区間が、実行の全検索区間を含んでいません"), locale.T("実行開始の 30 秒前から、終了後の待機区間までを含めて、再度エクスポートしてください"), true)
	}
	if in.AlertFile == nil && !in.NoAlerts {
		diagnostic("upload_alert_evidence_missing", locale.T("アラートファイル、または該当区間の「アラートなし」の確認がありません"), locale.T("同じ UUID と区間で検索したアラートファイルをアップロードするか、実際に検索したうえで「アラートなし」を確認してください"), true)
	}
	if in.NoAlerts {
		diagnostic("upload_no_alerts_attested", locale.T("ユーザーが、該当区間にアラートがないことを明示しました"), locale.T("この確認は、SIEM の自動検索結果ではありません。検索条件と元の検索結果を別途確認してください"), false)
	}
	files := []struct {
		kind string
		file UploadFile
	}{{"audit", in.AuditFile}}
	if in.AlertFile != nil {
		files = append(files, struct {
			kind string
			file UploadFile
		}{"alert", *in.AlertFile})
	}
	seen := map[string][32]byte{}
	counts := map[string]int{}
	conflicts, unknownActions := 0, 0
	invalidDetails := 0
	invalidEvent := func(code, file string, line int, fieldName, message string) {
		out.Upload.Stats.InvalidEvents++
		if invalidDetails >= 10 {
			return
		}
		invalidDetails++
		out.Diagnostics = append(out.Diagnostics, Diagnostic{Code: code, Certainty: "observed", FileName: file, Line: line,
			Message: fmt.Sprintf(locale.T("フィールド %s: %s"), fieldName, message), Recommendation: locale.T("該当するファイル・行の原文と、実行当時のフィールドマッピングを確認してください。この観測だけで、収集機能や機器の故障と断定することはできません")})
	}
	unknownActionIDs := []string{}
	for _, item := range files {
		file := item.file
		if !utf8.ValidString(file.Name) || strings.TrimSpace(file.Name) == "" || len(file.Name) > 255 || strings.ContainsAny(file.Name, "\x00\r\n") {
			return nil, uploadInvalid(locale.T("ファイル名は、空ではない UTF-8 文字列で、255 バイト以下である必要があります"))
		}
		if !utf8.ValidString(file.Content) || strings.ContainsRune(file.Content, 0) {
			return nil, uploadInvalid(locale.T("ファイルの原文は、NUL 文字を含まない UTF-8 テキストである必要があります"))
		}
		sum := sha256.Sum256([]byte(file.Content))
		provenance := UploadedFileEvidence{Kind: item.kind, Name: file.Name, SHA256: hex.EncodeToString(sum[:]), Bytes: len(file.Content), Content: file.Content}
		err := readUploadRows(file, func(fields map[string]any, line int) error {
			provenance.Rows++
			stats := &out.Upload.Stats
			stats.TotalRows++
			if stats.TotalRows > MaxUploadRows {
				return uploadInvalid(locale.T("ファイルのイベント合計は 5000 件以下である必要があります"))
			}
			correlationValue := field(fields, c.CorrelationField)
			correlation, ok := correlationValue.(string)
			if correlationValue == nil || ok && correlation == "" {
				invalidEvent("upload_missing_correlation", file.Name, line, c.CorrelationField, locale.T("実行 UUID がないか、空です"))
				return nil
			}
			if !ok {
				invalidEvent("upload_invalid_correlation", file.Name, line, c.CorrelationField, locale.T("実行 UUID が文字列ではありません"))
				return nil
			}
			if correlation != q.CorrelationID {
				stats.Unrelated++
				return nil
			}
			timestampValue := field(fields, c.TimestampField)
			if timestampValue == nil {
				invalidEvent("upload_missing_timestamp", file.Name, line, c.TimestampField, locale.T("イベントの時刻がありません"))
				return nil
			}
			occurred, timeErr := eventTime(timestampValue)
			if timeErr != nil {
				invalidEvent("upload_invalid_timestamp", file.Name, line, c.TimestampField, locale.T("時刻を RFC 3339 または Unix 秒として解釈できません"))
				return nil
			}
			if occurred.Before(q.Start) || !occurred.Before(q.End) || occurred.Before(in.CoverageStart) || !occurred.Before(in.CoverageEnd) {
				stats.OutsideWindow++
				return nil
			}
			raw, err := json.Marshal(fields)
			if err != nil {
				return uploadInvalid(locale.T("イベントの原文を保存できませんでした"))
			}
			if len(raw) > MaxUploadRecordBytes {
				return uploadInvalid(locale.T("正規化したイベント 1 件は 128 KiB 以下である必要があります"))
			}
			payloadHash := sha256.Sum256(raw)
			id := ""
			switch value := field(fields, c.EventIDField).(type) {
			case nil:
			case string:
				id = value
			case json.Number:
				id = value.String()
			default:
				invalidEvent("upload_invalid_event_id", file.Name, line, c.EventIDField, locale.T("イベント ID が文字列でも数値でもありません"))
				return nil
			}
			if id == "" {
				id = "sha256:" + hex.EncodeToString(payloadHash[:])
			}
			if len(id) > 1024 {
				invalidEvent("upload_invalid_event_id", file.Name, line, c.EventIDField, locale.T("イベント ID が 1024 バイトを超えています"))
				return nil
			}
			key := item.kind + ":" + id
			if previous, exists := seen[key]; exists {
				stats.DuplicateEvents++
				if previous != payloadHash {
					conflicts++
				}
				return nil
			}
			seen[key] = payloadHash
			if counts[item.kind] >= MaxUploadEventsPerKind {
				stats.Truncated++
				return nil
			}
			action := "unknown"
			switch strings.ToLower(textField(field(fields, c.ActionField))) {
			case "block", "blocked", "deny", "denied":
				action = "blocked"
			case "allow", "allowed", "pass", "passed":
				action = "allowed"
			}
			if item.kind == "audit" && action == "unknown" {
				unknownActions++
				if len(unknownActionIDs) < 20 {
					unknownActionIDs = append(unknownActionIDs, id)
				}
			}
			out.Events = append(out.Events, Event{ID: id, Kind: item.kind, CorrelationID: correlation, OccurredAt: occurred, Action: action, Raw: raw, FileName: file.Name, Line: line})
			counts[item.kind]++
			stats.Matched++
			return nil
		})
		if err != nil {
			return nil, err
		}
		out.Upload.Files = append(out.Upload.Files, provenance)
	}
	if len(out.Upload.Files) == 2 && out.Upload.Files[0].Bytes > 0 && out.Upload.Files[0].SHA256 == out.Upload.Files[1].SHA256 {
		diagnostic("upload_duplicate_sources", locale.T("監査ファイルとアラートファイルの原文が同じです。監査ログのコピーだけでは、検知アラートを確認できません"), locale.T("実際の検知システムから別途エクスポートしたアラートファイルを選択してください。異なるファイルであっても、出所の真正性までは自動検証されません"), true)
	}
	stats := out.Upload.Stats
	if stats.InvalidEvents > 0 {
		diagnostic("upload_invalid_events", fmt.Sprintf(locale.T("UUID・時刻・イベント ID を確認できないイベント %d 件が除外されました"), stats.InvalidEvents), locale.T("ファイルのフィールドマッピングと時刻形式を確認してください。フィールドの欠落だけで、収集機能の故障と断定することはできません"), true)
	}
	if stats.Unrelated > 0 {
		diagnostic("upload_other_execution", fmt.Sprintf(locale.T("別の実行 UUID のイベント %d 件が除外されました"), stats.Unrelated), locale.T("選択した実行の UUID が、元のリクエストと監査・アラートログに同じ形で記録されているかを確認してください"), false)
	}
	if stats.OutsideWindow > 0 {
		diagnostic("upload_outside_window", fmt.Sprintf(locale.T("検索またはファイル収集の区間外のイベント %d 件が除外されました"), stats.OutsideWindow), locale.T("ログの時刻・タイムゾーンと、実行およびファイル収集の区間を確認してください"), false)
	}
	if stats.DuplicateEvents > 0 {
		diagnostic("upload_duplicate_events", fmt.Sprintf(locale.T("重複したイベント ID %d 件が除外されました"), stats.DuplicateEvents), locale.T("イベント ID が出所内で一意かを確認してください。同一原文の重複は 1 回だけ数えます"), false)
	}
	if conflicts > 0 {
		diagnostic("upload_conflicting_events", fmt.Sprintf(locale.T("同じイベント ID に異なる原文が %d 件あるため、判定を保留します"), conflicts), locale.T("競合したログの元の出所とイベント識別フィールドを確認し、一意の ID で再度エクスポートしてください"), true)
	}
	if stats.Truncated > 0 {
		diagnostic("upload_event_limit", fmt.Sprintf(locale.T("種類ごとの上限 200 件を超えるイベントが %d 件あるため、判定を保留します"), stats.Truncated), locale.T("同一実行のログ範囲と、重複収集の有無を確認してください"), true)
	}
	if unknownActions > 0 {
		out.Diagnostics = append(out.Diagnostics, Diagnostic{Code: "upload_action_unknown", Certainty: "observed", Message: fmt.Sprintf(locale.T("監査イベント %d 件の遮断・許可の措置を解釈できません"), unknownActions), Recommendation: locale.T("実際のポリシー措置を記録したフィールドをマッピングしてください。HTTP ステータスコードで遮断の有無を代用して判定することはしません"), EventIDs: unknownActionIDs})
	}
	if counts["audit"] == 0 {
		diagnostic("upload_audit_missing", locale.T("選択した実行と検索区間に該当する監査イベントがありません"), locale.T("ファイルの選択・UUID の伝達・フィールドマッピング・時刻区間を確認してください。監査イベントがないことだけでは、未検知と判定しません"), true)
	}
	return out, nil
}

func readUploadRows(file UploadFile, consume func(map[string]any, int) error) error {
	content := strings.TrimPrefix(file.Content, "\ufeff")
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(file.Name))
	if ext == ".csv" {
		return readUploadCSV(content, consume)
	}
	if ext != ".json" && ext != ".jsonl" && ext != ".ndjson" && !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		firstLine, _, _ := strings.Cut(trimmed, "\n")
		if !strings.Contains(firstLine, ",") {
			return uploadInvalid(locale.T("JSON オブジェクト配列、JSONL、またはカンマ区切りの CSV ファイルが必要です"))
		}
		return readUploadCSV(content, consume)
	}
	if strings.HasPrefix(trimmed, "[") {
		d := json.NewDecoder(strings.NewReader(content))
		d.UseNumber()
		if _, err := d.Token(); err != nil {
			return uploadInvalid(locale.T("JSON 配列の構文が正しくありません"))
		}
		line, lineOffset := 1, 0
		for d.More() {
			start := d.InputOffset()
			rowOffset := int(start)
			for rowOffset < len(content) && strings.ContainsRune(" \r\n\t,", rune(content[rowOffset])) {
				rowOffset++
			}
			line += strings.Count(content[lineOffset:rowOffset], "\n")
			lineOffset = rowOffset
			count := 0
			value, err := readUploadJSONValue(d, 0, &count)
			if err != nil {
				return err
			}
			if d.InputOffset()-start > MaxUploadRecordBytes {
				return uploadInvalid(locale.T("イベント 1 件は 128 KiB 以下である必要があります"))
			}
			object, ok := value.(map[string]any)
			if !ok {
				return uploadInvalid(locale.T("JSON 配列の各イベントは、オブジェクトである必要があります"))
			}
			if err := consume(object, line); err != nil {
				return err
			}
		}
		if close, err := d.Token(); err != nil || close != json.Delim(']') {
			return uploadInvalid(locale.T("JSON 配列が完結していません"))
		}
		if _, err := d.Token(); err != io.EOF {
			return uploadInvalid(locale.T("JSON 配列の後ろに余分なデータがあります"))
		}
		return nil
	}
	scan := bufio.NewScanner(strings.NewReader(content))
	scan.Buffer(make([]byte, 4096), MaxUploadRecordBytes+2)
	for line := 1; scan.Scan(); line++ {
		raw := scan.Text()
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if len(raw) > MaxUploadRecordBytes {
			return uploadInvalid(locale.T("イベント 1 件は 128 KiB 以下である必要があります"))
		}
		d := json.NewDecoder(strings.NewReader(raw))
		d.UseNumber()
		count := 0
		value, err := readUploadJSONValue(d, 0, &count)
		if err != nil {
			return err
		}
		object, ok := value.(map[string]any)
		if !ok {
			return uploadInvalid(locale.T("JSONL の各行は、JSON オブジェクトである必要があります"))
		}
		if _, err := d.Token(); err != io.EOF {
			return uploadInvalid(locale.T("JSON オブジェクトの後ろに余分なデータがあります"))
		}
		if err := consume(object, line); err != nil {
			return err
		}
	}
	if scan.Err() != nil {
		return uploadInvalid(locale.T("イベント 1 件は 128 KiB 以下で、完全な UTF-8 の行である必要があります"))
	}
	return nil
}

func readUploadCSV(content string, consume func(map[string]any, int) error) error {
	r := csv.NewReader(strings.NewReader(content))
	header, err := r.Read()
	if err != nil || len(header) == 0 || r.InputOffset() > MaxUploadRecordBytes || len(header) > 256 {
		return uploadInvalid(locale.T("CSV の先頭行には、256 個以下の一意のフィールド名が必要です"))
	}
	seen := map[string]bool{}
	for _, key := range header {
		if key == "" || len(key) > 128 || seen[key] {
			return uploadInvalid(locale.T("CSV のフィールド名が、空・重複、または 128 バイトを超えています"))
		}
		seen[key] = true
	}
	for {
		start := r.InputOffset()
		row, err := r.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return uploadInvalid(locale.T("CSV の引用符または列数が正しくありません"))
		}
		if r.InputOffset()-start > MaxUploadRecordBytes {
			return uploadInvalid(locale.T("CSV のイベント 1 件は 128 KiB 以下である必要があります"))
		}
		line, _ := r.FieldPos(0)
		object := make(map[string]any, len(header))
		for i, key := range header {
			object[key] = row[i]
		}
		if err := consume(object, line); err != nil {
			return err
		}
	}
}

// Reject duplicate keys and decoded NUL before JSONB persistence, and bound
// nesting/values independently from the byte limit. Numbers remain json.Number.
func readUploadJSONValue(d *json.Decoder, depth int, count *int) (any, error) {
	if depth > 16 {
		return nil, uploadInvalid(locale.T("JSON のネストは 16 段階以下である必要があります"))
	}
	*count = *count + 1
	if *count > 4096 {
		return nil, uploadInvalid(locale.T("イベントの値は 4096 個以下である必要があります"))
	}
	token, err := d.Token()
	if err != nil {
		return nil, uploadInvalid(locale.T("JSON の文法が正しくありません"))
	}
	switch value := token.(type) {
	case json.Delim:
		if value == '{' {
			object := map[string]any{}
			for d.More() {
				keyToken, err := d.Token()
				key, ok := keyToken.(string)
				if err != nil || !ok || len(key) > 128 || strings.ContainsRune(key, 0) {
					return nil, uploadInvalid(locale.T("JSON のフィールド名は、NUL を含まず 128 バイト以下である必要があります"))
				}
				if _, exists := object[key]; exists {
					return nil, uploadInvalid(locale.T("重複した JSON フィールド名は許可されません"))
				}
				child, err := readUploadJSONValue(d, depth+1, count)
				if err != nil {
					return nil, err
				}
				object[key] = child
			}
			if close, err := d.Token(); err != nil || close != json.Delim('}') {
				return nil, uploadInvalid(locale.T("JSON オブジェクトが完結していません"))
			}
			return object, nil
		}
		if value == '[' {
			array := []any{}
			for d.More() {
				child, err := readUploadJSONValue(d, depth+1, count)
				if err != nil {
					return nil, err
				}
				array = append(array, child)
			}
			if close, err := d.Token(); err != nil || close != json.Delim(']') {
				return nil, uploadInvalid(locale.T("JSON 配列が完結していません"))
			}
			return array, nil
		}
		return nil, uploadInvalid(locale.T("JSON 値が正しくありません"))
	case string:
		if strings.ContainsRune(value, 0) || len(value) > MaxUploadRecordBytes {
			return nil, uploadInvalid(locale.T("JSON 文字列は、NUL を含まず 128 KiB 以下である必要があります"))
		}
	case json.Number:
		if len(value) > 256 {
			return nil, uploadInvalid(locale.T("数値は 256 バイト以下である必要があります"))
		}
		// Preserve decimal precision without admitting exponents that cannot be
		// represented by the evidence store's bounded JSONB numeric type.
		if i := strings.IndexAny(value.String(), "eE"); i >= 0 {
			exponent, err := strconv.Atoi(value.String()[i+1:])
			if err != nil || exponent < -1000 || exponent > 1000 {
				return nil, uploadInvalid(locale.T("数値の指数は -1000〜1000 の範囲である必要があります"))
			}
		}
	}
	return token, nil
}
