// Package defenseeval evaluates a deliberately small rule language against
// supplied events. It performs no network access, command execution, or live
// detection validation. Dataset expectations stay outside event objects.
package defenseeval

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"unicode/utf8"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

const (
	EngineVersion       = "liminwall-event-filter/v1"
	MaxCombinedLogBytes = 1 << 20
	MaxEvents           = 2000
	MaxRuleBytes        = 64 << 10
	MaxConditions       = 16
	MaxFieldLength      = 128
	MaxRuleValueBytes   = 4096
	MaxEventBytes       = 128 << 10
	MaxStringBytes      = 64 << 10
	MaxNestingDepth     = 16
	MaxEventValues      = 4096
	MaxNumberBytes      = 256
)

// ErrInvalid identifies invalid or oversized input, including malformed logs.
var ErrInvalid = errors.New(locale.T("防御ルール評価の入力が正しくありません"))

type DatasetSummary struct {
	Total   int `json:"total"`
	Matched int `json:"matched"`
	// Missed counts no_match events in either dataset. For control events this
	// is the expected result, not an indication that a detection was missed.
	Missed       int `json:"missed"`
	Inconclusive int `json:"inconclusive"`
}

type Evaluation struct {
	Dataset string `json:"dataset"`
	// Line is the physical 1-based JSONL line or the 1-based JSON-array index.
	Line    int    `json:"line"`
	Outcome string `json:"outcome"`
	// MissingFields includes both absent fields and incompatible value types.
	MissingFields []string `json:"missing_fields"`
}

type Result struct {
	Engine      string         `json:"engine"`
	Verdict     string         `json:"verdict"`
	Target      DatasetSummary `json:"target"`
	Control     DatasetSummary `json:"control"`
	Reasons     []string       `json:"reasons"`
	Evaluations []Evaluation   `json:"evaluations"`
}

type condition struct {
	field, op string
	value     any
}
type event struct {
	line   int
	fields map[string]any
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Evaluate applies all rule conditions to every supplied event. A pass requires
// nonempty target/control sets, all target events matching, no control events
// matching, and no unevaluable referenced fields. This is log replay only.
func Evaluate(ruleText, targetLogs, controlLogs string) (*Result, error) {
	if len(targetLogs) > MaxCombinedLogBytes || len(controlLogs) > MaxCombinedLogBytes-len(targetLogs) {
		return nil, invalidMsg(locale.T("対象・対照ログの合計は 1 MiB 以下である必要があります"))
	}
	rule, err := parseRule(ruleText)
	if err != nil {
		return nil, err
	}
	target, err := parseLogs(targetLogs, locale.T("対象"), MaxEvents)
	if err != nil {
		return nil, err
	}
	control, err := parseLogs(controlLogs, locale.T("対照"), MaxEvents-len(target))
	if err != nil {
		return nil, err
	}
	out := &Result{Engine: EngineVersion, Verdict: "pass", Reasons: []string{}, Evaluations: []Evaluation{}}
	for _, dataset := range []struct {
		name    string
		events  []event
		summary *DatasetSummary
	}{
		{"target", target, &out.Target}, {"control", control, &out.Control},
	} {
		for _, e := range dataset.events {
			v := evaluateEvent(rule, e)
			v.Dataset = dataset.name
			dataset.summary.Total++
			switch v.Outcome {
			case "match":
				dataset.summary.Matched++
			case "no_match":
				dataset.summary.Missed++
			default:
				dataset.summary.Inconclusive++
			}
			out.Evaluations = append(out.Evaluations, v)
		}
	}
	if out.Target.Total == 0 {
		out.Reasons = append(out.Reasons, locale.T("対象ログが空のため、評価を完了できません"))
	}
	if out.Control.Total == 0 {
		out.Reasons = append(out.Reasons, locale.T("対照ログが空のため、誤検知の有無を評価できません"))
	}
	if out.Target.Inconclusive+out.Control.Inconclusive > 0 {
		out.Reasons = append(out.Reasons, locale.T("一部のイベントで参照フィールドが存在しない、または型が異なるため、判定できません"))
	}
	if out.Target.Missed > 0 {
		out.Reasons = append(out.Reasons, fmt.Sprintf(locale.T("対象イベント %d 件がルールに一致しません"), out.Target.Missed))
	}
	if out.Control.Matched > 0 {
		out.Reasons = append(out.Reasons, fmt.Sprintf(locale.T("対照イベント %d 件がルールに一致したため、誤検知が発生しました"), out.Control.Matched))
	}
	if out.Target.Missed > 0 || out.Control.Matched > 0 {
		out.Verdict = "fail"
	}
	if out.Target.Total == 0 || out.Control.Total == 0 || out.Target.Inconclusive+out.Control.Inconclusive > 0 {
		out.Verdict = "inconclusive"
	}
	return out, nil
}

func parseRule(raw string) ([]condition, error) {
	if len(raw) > MaxRuleBytes {
		return nil, invalidMsg(locale.T("ルールは 64 KiB 以下である必要があります"))
	}
	v, err := parseObject(raw)
	if err != nil {
		return nil, invalid(locale.T("ルール JSON: %s"), err)
	}
	if len(v) != 2 || v["version"] != json.Number("1") {
		return nil, invalidMsg(locale.T("ルールには version: 1 と all フィールドのみを含めてください"))
	}
	all, ok := v["all"].([]any)
	if !ok || len(all) == 0 || len(all) > MaxConditions {
		return nil, invalidMsg(locale.T("all には 1〜16 個の条件が必要です"))
	}
	conditions := make([]condition, 0, len(all))
	for i, rawCondition := range all {
		c, ok := rawCondition.(map[string]any)
		if !ok || len(c) != 3 {
			return nil, invalid(locale.T("条件 %d には field、op、value のみを含めてください"), i+1)
		}
		field, fieldOK := c["field"].(string)
		op, opOK := c["op"].(string)
		value, valueOK := c["value"]
		if !fieldOK || field == "" || utf8.RuneCountInString(field) > MaxFieldLength || !opOK || !valueOK {
			return nil, invalid(locale.T("条件 %d のフィールド名または演算子が正しくありません"), i+1)
		}
		// Referenced names can appear in missing_fields and be persisted as
		// JSONB. PostgreSQL cannot represent a decoded NUL in a JSON string.
		if strings.ContainsRune(field, 0) {
			return nil, invalid(locale.T("条件 %d のフィールド名に NUL 文字は使用できません"), i+1)
		}
		if op != "eq" && op != "neq" && op != "contains" {
			return nil, invalid(locale.T("条件 %d: 対応している演算子は eq、neq、contains のみです"), i+1)
		}
		switch value := value.(type) {
		case string:
			if len(value) > MaxRuleValueBytes {
				return nil, invalidMsg(locale.T("条件の値は 4096 バイト以下である必要があります"))
			}
		case json.Number, bool:
			if op == "contains" {
				return nil, invalidMsg(locale.T("contains 条件の値は文字列である必要があります"))
			}
		default:
			return nil, invalidMsg(locale.T("条件の値は null ではない文字列・数値・真偽値である必要があります"))
		}
		conditions = append(conditions, condition{field: field, op: op, value: value})
	}
	return conditions, nil
}

// A literal dotted key on the event root takes precedence, including a null or
// incompatible value. Only if that exact key is absent do we traverse nested
// object keys split on dots. Arrays and mixed dotted/nested paths are not indexed.
func lookup(fields map[string]any, field string) (any, bool) {
	if value, exists := fields[field]; exists {
		return value, true
	}
	var value any = fields
	for _, segment := range strings.Split(field, ".") {
		object, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		var exists bool
		value, exists = object[segment]
		if !exists {
			return nil, false
		}
	}
	return value, true
}

func evaluateEvent(rule []condition, e event) Evaluation {
	out := Evaluation{Line: e.line, Outcome: "match", MissingFields: []string{}}
	missing := map[string]bool{}
	matched := true
	for _, c := range rule {
		actual, found := lookup(e.fields, c.field)
		conditionMatch, evaluable := compare(actual, c.value, c.op)
		if !found || !evaluable {
			if !missing[c.field] {
				out.MissingFields = append(out.MissingFields, c.field)
				missing[c.field] = true
			}
		} else if !conditionMatch {
			matched = false
		}
	}
	if len(out.MissingFields) > 0 {
		out.Outcome = "inconclusive"
	} else if !matched {
		out.Outcome = "no_match"
	}
	return out
}

func compare(actual, expected any, op string) (bool, bool) {
	var equal bool
	switch expected := expected.(type) {
	case string:
		actual, ok := actual.(string)
		if !ok {
			return false, false
		}
		if op == "contains" {
			return strings.Contains(actual, expected), true
		}
		equal = actual == expected
	case bool:
		actual, ok := actual.(bool)
		if !ok {
			return false, false
		}
		equal = actual == expected
	case json.Number:
		actual, ok := actual.(json.Number)
		if !ok {
			return false, false
		}
		equal = canonicalNumber(actual) == canonicalNumber(expected)
	default:
		return false, false
	}
	if op == "neq" {
		equal = !equal
	}
	return equal, true
}

// Normalize decimal digits and exponent instead of converting to float64 or
// expanding huge exponents. 1, 1.0, and 10e-1 compare equally; integers beyond
// 2^53 remain distinct. Exponent arithmetic is bounded by MaxNumberBytes.
func canonicalNumber(value json.Number) string {
	raw := string(value)
	sign := ""
	if strings.HasPrefix(raw, "-") {
		sign = "-"
		raw = raw[1:]
	}
	exponent := new(big.Int)
	if i := strings.IndexAny(raw, "eE"); i >= 0 {
		exponent.SetString(raw[i+1:], 10)
		raw = raw[:i]
	}
	if i := strings.IndexByte(raw, '.'); i >= 0 {
		exponent.Sub(exponent, big.NewInt(int64(len(raw)-i-1)))
		raw = raw[:i] + raw[i+1:]
	}
	raw = strings.TrimLeft(raw, "0")
	if raw == "" {
		return "0"
	}
	trimmed := strings.TrimRight(raw, "0")
	exponent.Add(exponent, big.NewInt(int64(len(raw)-len(trimmed))))
	return sign + trimmed + "e" + exponent.String()
}

// invalidMsg は書式引数のない検証エラー用である。文言が locale.T で決まる実行時の値なので
// invalid の書式文字列の位置に置くと go vet が拒否する。そのため %s 引数で包む。
func invalidMsg(msg string) error {
	return fmt.Errorf("%w: %s", ErrInvalid, msg)
}
