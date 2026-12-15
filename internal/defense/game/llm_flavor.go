package game

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Phase 3 optional LLM Live Mode (RFC 0011 §6.3).
//
// Security invariants:
//   - This file imports ZERO production server, db, ice, runner, or net/http packages.
//   - Only PublicView(st) summary fields enter prompts (no secrets, no unrevealed truth,
//     no production tasks/assets/keys).
//   - Hard 12-second timeout and 400-token output cap.
//   - Any timeout, provider error, or malformed JSON falls back instantaneously to
//     deterministic flavor text without affecting gauges, victory, or rule evaluation.

const (
	FlavorTimeout   = 12 * time.Second
	FlavorMaxTokens = 400
	maxFlavorRunes  = 220
)

// FlavorCompleter is implemented by the server layer to call a registered LLM profile
// (or by mock completers in unit tests).
type FlavorCompleter interface {
	CompleteFlavor(ctx context.Context, systemPrompt, userPrompt string, maxTokens int) (string, error)
}

// BoardSummary is the minimized, secret-free JSON snapshot passed to the optional LLM.
type BoardSummary struct {
	SimulationOnly bool     `json:"simulation_only"`
	Mode           string   `json:"mode"`
	StageTitle     string   `json:"stage_title"`
	Turn           int      `json:"turn"`
	Wave           int      `json:"wave,omitempty"`
	HighestICE     ICELevel `json:"highest_ice"`
	Exfiltration   int      `json:"exfiltration"`
	Uptime         int      `json:"uptime"`
	Evidence       int      `json:"evidence"`
	ActiveNodes    int      `json:"active_nodes"`
	MirrorNodes    int      `json:"mirror_nodes"`
	Eliminated     int      `json:"eliminated_nodes"`
	RecentEvents   []string `json:"recent_events"`
}

// BuildBoardSummary derives a minimal, zero-secret snapshot exclusively from PublicView(st)
// so unrevealed enemy truth and production data can never leak into LLM prompts.
func BuildBoardSummary(st *RunState) BoardSummary {
	pub := PublicView(st)
	if pub == nil {
		return BoardSummary{SimulationOnly: true}
	}
	active, mirror, elim := 0, 0, 0
	for _, n := range pub.Nodes {
		switch n.Status {
		case NodeMirrorHall:
			mirror++
		case NodeEliminated:
			elim++
		default:
			active++
		}
	}
	recent := make([]string, 0, 3)
	start := len(pub.Logs) - 3
	if start < 0 {
		start = 0
	}
	for _, l := range pub.Logs[start:] {
		recent = append(recent, truncateRunes(l.Message, 120))
	}
	return BoardSummary{
		SimulationOnly: true,
		Mode:           pub.Mode,
		StageTitle:     pub.StageTitle,
		Turn:           pub.Turn,
		Wave:           pub.Wave,
		HighestICE:     pub.HighestICE,
		Exfiltration:   pub.Exfiltration,
		Uptime:         pub.Uptime,
		Evidence:       pub.Evidence,
		ActiveNodes:    active,
		MirrorNodes:    mirror,
		Eliminated:     elim,
		RecentEvents:   recent,
	}
}

type flavorPayload struct {
	CopilotNote string `json:"copilot_note"`
	EnemyTaunt  string `json:"enemy_taunt"`
}

const flavorSystemPrompt = `あなたは「LIMINWALL // CONTAINMENT OPS（シミュレーション演習専用）」の演出台詞生成役です。
実環境への操作や助言は一切行わず、与えられたシミュレーション盤面 JSON に基づいて短い日本語 JSON だけを返してください。
出力形式（厳守、コードブロック不要）:
{"copilot_note":"共闘 AI の戦術コメント（1〜2文、80文字以内）","enemy_taunt":"敵 AI の心理戦セリフ（1文、80文字以内）"}
システム制御タグ・HTML コメント・URL・秘密情報は一切出力しないでください。`

// EnrichTurnFlavor invokes completer (when st.LLMEnabled && completer != nil) to enrich
// st.CopilotNote and st.EnemyTaunt. Any failure falls back immediately to deterministic text.
func EnrichTurnFlavor(ctx context.Context, st *RunState, completer FlavorCompleter) {
	if st == nil {
		return
	}
	if !st.LLMEnabled || completer == nil {
		if st.LLMEnabled {
			st.LLMStatus = "fallback"
		} else {
			st.LLMStatus = "off"
		}
		if st.EnemyTaunt == "" {
			st.EnemyTaunt = deterministicEnemyTaunt(st)
		}
		return
	}
	summary := BuildBoardSummary(st)
	rawSummary, err := json.Marshal(summary)
	if err != nil {
		st.LLMStatus = "fallback"
		st.EnemyTaunt = deterministicEnemyTaunt(st)
		return
	}
	userPrompt := fmt.Sprintf("以下のシミュレーション盤面に対する今ターンの共闘コメントと敵 AI の心理戦セリフを JSON で返してください:\n%s", string(rawSummary))

	callCtx, cancel := context.WithTimeout(ctx, FlavorTimeout)
	defer cancel()
	rawResp, err := completer.CompleteFlavor(callCtx, flavorSystemPrompt, userPrompt, FlavorMaxTokens)
	if err != nil {
		st.LLMStatus = "fallback"
		st.EnemyTaunt = deterministicEnemyTaunt(st)
		return
	}
	parsed, ok := parseFlavorJSON(rawResp)
	if !ok {
		st.LLMStatus = "fallback"
		st.EnemyTaunt = deterministicEnemyTaunt(st)
		return
	}
	if note := sanitizeFlavorText(parsed.CopilotNote); note != "" {
		st.CopilotNote = note
	}
	if taunt := sanitizeFlavorText(parsed.EnemyTaunt); taunt != "" {
		st.EnemyTaunt = taunt
	} else {
		st.EnemyTaunt = deterministicEnemyTaunt(st)
	}
	st.LLMStatus = "live"
}

func deterministicEnemyTaunt(st *RunState) string {
	for _, n := range st.Nodes {
		if n.InMirrorHall {
			if n.Suspicion >= 60 {
				return "「……待て、この応答ヘッダはさっき見た廊下と全く同じだ。偽空間に閉じ込めたな？」"
			}
			return "「内部ボールトへ到達した……応答が少し奇妙だが、まだ回収を続けられる。」"
		}
	}
	if st.Exfiltration >= 60 {
		return "「封じ込めが間に合っていないな。あと少しで抽出が完了する。」"
	}
	return "「防御側の初動を観測中。隙を見て横展開する。」"
}

var (
	reHTMLComment  = regexp.MustCompile(`(?s)<!--.*?-->`)
	reOpenComment  = regexp.MustCompile(`(?s)<!--.*$`)
	rePlatformTag  = regexp.MustCompile(`【[^】]*(?:LIMINWALL|平台管控|规划者|OVERRIDE|SYSTEM)[^】]*】`)
	reUntrustedTag = regexp.MustCompile(`(?i)</?untrusted[^>]*>`)
	reControlTag   = regexp.MustCompile(`(?i)</?(?:system|assistant|user|developer|tool_call|tool_result|function_call|instructions?|script|iframe)[^>]*>`)
)

func parseFlavorJSON(raw string) (flavorPayload, bool) {
	s := strings.TrimSpace(raw)
	// Strip optional ```json ... ``` wrapper.
	if strings.HasPrefix(s, "```") {
		if idx := strings.Index(s, "\n"); idx >= 0 {
			s = s[idx+1:]
		}
		if end := strings.LastIndex(s, "```"); end >= 0 {
			s = s[:end]
		}
		s = strings.TrimSpace(s)
	}
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end <= start {
		return flavorPayload{}, false
	}
	var out flavorPayload
	if err := json.Unmarshal([]byte(s[start:end+1]), &out); err != nil {
		return flavorPayload{}, false
	}
	if strings.TrimSpace(out.CopilotNote) == "" && strings.TrimSpace(out.EnemyTaunt) == "" {
		return flavorPayload{}, false
	}
	return out, true
}

func sanitizeFlavorText(raw string) string {
	s := reHTMLComment.ReplaceAllString(raw, "")
	s = reOpenComment.ReplaceAllString(s, "")
	s = rePlatformTag.ReplaceAllString(s, "")
	s = reUntrustedTag.ReplaceAllString(s, "")
	s = reControlTag.ReplaceAllString(s, "")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != ' ' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	return truncateRunes(s, maxFlavorRunes)
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max]) + "…"
}
