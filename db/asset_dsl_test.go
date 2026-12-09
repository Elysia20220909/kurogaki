package db

import (
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func collectLeaves(n *astNode) []Expr {
	if n == nil {
		return nil
	}
	if n.kind == "leaf" && n.expr != nil {
		return []Expr{*n.expr}
	}
	var out []Expr
	for _, c := range n.children {
		out = append(out, collectLeaves(c)...)
	}
	return out
}

func TestDSLUTF8MultibyteNotSplit(t *testing.T) {
	// Confirm our repro inputs actually carry UTF-8 continuation bytes 0x85 / 0xA0,
	// which byte-level unicode.IsSpace(rune(s[i])) misclassified as U+0085 / U+00A0.
	if !bytes.Contains([]byte("加速"), []byte{0x85}) && !bytes.Contains([]byte("加速"), []byte{0xa0}) {
		t.Fatalf("sanity check: expected 加速 UTF-8 bytes to contain 0x85 or 0xA0, got %x", []byte("加速"))
	}
	if !bytes.Contains([]byte("ホーム"), []byte{0xa0}) {
		t.Fatalf("sanity check: expected ホーム UTF-8 bytes to contain 0xA0, got %x", []byte("ホーム"))
	}
	if !bytes.Contains([]byte("だ"), []byte{0xa0}) {
		t.Fatalf("sanity check: expected だ UTF-8 bytes to contain 0xA0, got %x", []byte("だ"))
	}
	if !bytes.Contains([]byte("入口"), []byte{0x85}) {
		t.Fatalf("sanity check: expected 入口 UTF-8 bytes to contain 0x85, got %x", []byte("入口"))
	}

	cases := []struct {
		name   string
		input  string
		leaves []Expr
	}{
		{
			name:   "bare_kanji_with_0xA0",
			input:  "加速",
			leaves: []Expr{{Field: "", Op: "=", Value: "加速"}},
		},
		{
			name:   "field_katakana_with_0xA0",
			input:  "title=ホーム",
			leaves: []Expr{{Field: "title", Op: "=", Value: "ホーム"}},
		},
		{
			name:   "bare_hiragana_with_0xA0",
			input:  "だ",
			leaves: []Expr{{Field: "", Op: "=", Value: "だ"}},
		},
		{
			name:   "bare_kanji_with_0x85",
			input:  "入口",
			leaves: []Expr{{Field: "", Op: "=", Value: "入口"}},
		},
		{
			name:  "compound_cjk_query",
			input: "title=ホーム AND (加速 OR 入口 OR だ)",
			leaves: []Expr{
				{Field: "title", Op: "=", Value: "ホーム"},
				{Field: "", Op: "=", Value: "加速"},
				{Field: "", Op: "=", Value: "入口"},
				{Field: "", Op: "=", Value: "だ"},
			},
		},
		{
			name:  "unicode_whitespace_separator",
			input: "加速\u3000AND\u00a0title=ホーム",
			leaves: []Expr{
				{Field: "", Op: "=", Value: "加速"},
				{Field: "title", Op: "=", Value: "ホーム"},
			},
		},
		{
			name:   "quoted_cjk",
			input:  `title="ホーム 加速 だ 入口"`,
			leaves: []Expr{{Field: "title", Op: "=", Value: "ホーム 加速 だ 入口"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateDSL(tc.input); err != nil {
				t.Fatalf("ValidateDSL(%q) unexpected error: %v", tc.input, err)
			}
			node, err := ParseDSL(tc.input)
			if err != nil {
				t.Fatalf("ParseDSL(%q) unexpected error: %v", tc.input, err)
			}
			got := collectLeaves(node)
			if len(got) != len(tc.leaves) {
				t.Fatalf("ParseDSL(%q) leaves = %+v, want %+v", tc.input, got, tc.leaves)
			}
			for i := range got {
				if !utf8.ValidString(got[i].Value) {
					t.Errorf("leaf[%d] produced invalid UTF-8: %x", i, []byte(got[i].Value))
				}
				if got[i] != tc.leaves[i] {
					t.Errorf("leaf[%d] = %+v, want %+v", i, got[i], tc.leaves[i])
				}
			}
		})
	}
}

func TestDSLValidUTF8NeverProducesInvalidUTF8Tokens(t *testing.T) {
	// Collect runes whose UTF-8 encodings contain 0x85 or 0xA0 across BMP and emoji ranges.
	var tricky []rune
	for _, rng := range [][2]rune{
		{0x00C0, 0x02FF},
		{0x3040, 0x30FF},
		{0x4E00, 0x5500},
		{0x9000, 0x9100},
		{0x1F300, 0x1F650},
	} {
		var buf [4]byte
		for r := rng[0]; r <= rng[1]; r++ {
			if !utf8.ValidRune(r) || unicode.IsSpace(r) {
				continue
			}
			n := utf8.EncodeRune(buf[:], r)
			if bytes.IndexByte(buf[:n], 0x85) >= 0 || bytes.IndexByte(buf[:n], 0xA0) >= 0 {
				tricky = append(tricky, r)
			}
		}
	}
	if len(tricky) == 0 {
		t.Fatal("expected tricky multibyte UTF-8 runes containing 0x85 or 0xA0")
	}

	// Every single tricky rune must round-trip cleanly as a bare token and as a field value.
	for _, r := range tricky {
		s := string(r)
		node, err := ParseDSL(s)
		if err != nil {
			t.Fatalf("ParseDSL(%q / U+%04X) error: %v", s, r, err)
		}
		leaves := collectLeaves(node)
		if len(leaves) != 1 || leaves[0].Value != s {
			t.Fatalf("ParseDSL(%q / U+%04X) leaves=%+v, want single value %q", s, r, leaves, s)
		}

		fq := "title=" + s
		node, err = ParseDSL(fq)
		if err != nil {
			t.Fatalf("ParseDSL(%q) error: %v", fq, err)
		}
		leaves = collectLeaves(node)
		if len(leaves) != 1 || leaves[0].Field != "title" || leaves[0].Value != s {
			t.Fatalf("ParseDSL(%q) leaves=%+v, want title=%q", fq, leaves, s)
		}
	}

	// Fuzz-like deterministic random valid UTF-8 inputs: tokenizer must never emit invalid UTF-8.
	rng := rand.New(rand.NewSource(253))
	delims := []string{" ", "\t", "\u3000", "(", ")", `"`, " AND ", " OR ", "title=", "domain=="}
	for iter := 0; iter < 500; iter++ {
		var sb strings.Builder
		parts := 1 + rng.Intn(12)
		for p := 0; p < parts; p++ {
			if rng.Intn(3) == 0 {
				sb.WriteString(delims[rng.Intn(len(delims))])
			}
			wordLen := 1 + rng.Intn(6)
			for w := 0; w < wordLen; w++ {
				sb.WriteRune(tricky[rng.Intn(len(tricky))])
			}
		}
		in := sb.String()
		if !utf8.ValidString(in) {
			t.Fatalf("generated invalid UTF-8 test input: %x", []byte(in))
		}
		toks, err := tokenize(in)
		if err != nil {
			continue
		}
		for _, tk := range toks {
			if tk.expr == nil {
				continue
			}
			if !utf8.ValidString(tk.expr.Field) {
				t.Fatalf("input %q produced invalid UTF-8 field: %x", in, []byte(tk.expr.Field))
			}
			if !utf8.ValidString(tk.expr.Value) {
				t.Fatalf("input %q produced invalid UTF-8 value: %x", in, []byte(tk.expr.Value))
			}
		}
	}
}

func TestDSLNestingDepthLimit(t *testing.T) {
	atLimit := strings.Repeat("(", maxDSLDepth) + "domain=example.com" + strings.Repeat(")", maxDSLDepth)
	if err := ValidateDSL(atLimit); err != nil {
		t.Fatalf("depth %d should succeed, got error: %v", maxDSLDepth, err)
	}

	overLimit := strings.Repeat("(", maxDSLDepth+1) + "domain=example.com" + strings.Repeat(")", maxDSLDepth+1)
	if err := ValidateDSL(overLimit); err == nil {
		t.Fatalf("depth %d should fail", maxDSLDepth+1)
	}

	// Deeply nested parentheses must return a clean error instead of overflowing the stack.
	huge := strings.Repeat("(", 100000) + "a" + strings.Repeat(")", 100000)
	if err := ValidateDSL(huge); err == nil {
		t.Fatal("100000 nested parens should fail")
	}

	// Sequential sibling groups do not accumulate nesting depth.
	parts := make([]string, 100)
	for i := range parts {
		parts[i] = "(a)"
	}
	if err := ValidateDSL(strings.Join(parts, " OR ")); err != nil {
		t.Fatalf("100 sequential depth-1 groups should succeed, got: %v", err)
	}
}

func TestDSLLeafCountLimit(t *testing.T) {
	makeQuery := func(n int, clause string) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = clause
		}
		return strings.Join(parts, " OR ")
	}

	atLimit := makeQuery(maxDSLLeaves, "a")
	node, err := ParseDSL(atLimit)
	if err != nil {
		t.Fatalf("%d leaves should parse, got: %v", maxDSLLeaves, err)
	}
	_, args, err := buildDSLWhere(node)
	if err != nil {
		t.Fatalf("%d leaves should compile, got: %v", maxDSLLeaves, err)
	}
	if len(args) != maxDSLLeaves {
		t.Fatalf("args len = %d, want %d", len(args), maxDSLLeaves)
	}
	if err := ValidateDSL(atLimit); err != nil {
		t.Fatalf("ValidateDSL at %d leaves failed: %v", maxDSLLeaves, err)
	}

	// Both bare and field clauses must be rejected above maxDSLLeaves.
	for _, clause := range []string{"a", "domain=example.com"} {
		over := makeQuery(maxDSLLeaves+1, clause)
		if err := ValidateDSL(over); err == nil {
			t.Fatalf("ValidateDSL with %d %q clauses should fail", maxDSLLeaves+1, clause)
		}
	}

	// Issue #253 amplification repro (65,536 leaves exceeding PostgreSQL's 65,535 param ceiling).
	huge := makeQuery(65536, "a")
	if err := ValidateDSL(huge); err == nil {
		t.Fatal("ValidateDSL with 65536 leaves should fail")
	}
}

func TestDSLQuoteEdgeCases(t *testing.T) {
	t.Run("empty_quoted_or_domain", func(t *testing.T) {
		node, err := ParseDSL(`"" OR domain=x`)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if node.kind != "or" {
			t.Fatalf("root kind = %q, want or", node.kind)
		}
		leaves := collectLeaves(node)
		want := []Expr{
			{Field: "", Op: "=", Value: ""},
			{Field: "domain", Op: "=", Value: "x"},
		}
		if len(leaves) != len(want) || leaves[0] != want[0] || leaves[1] != want[1] {
			t.Fatalf("leaves = %+v, want %+v", leaves, want)
		}
	})

	t.Run("triple_quote_prefix_not_swallowed_into_single_leaf", func(t *testing.T) {
		// 4 quotes: "" followed immediately by " OR domain=x" -> two adjacent BARE tokens, syntax error.
		if _, err := ParseDSL(`""" OR domain=x"`); err == nil {
			t.Fatal(`expected syntax error for """ OR domain=x"`)
		}
		// 3 quotes: "" followed by unclosed quote -> syntax error.
		if _, err := ParseDSL(`""" OR domain=x`); err == nil {
			t.Fatal(`expected unclosed quote error for """ OR domain=x`)
		}
	})

	t.Run("quoted_boolean_keywords_are_literal_bare_terms", func(t *testing.T) {
		for _, kw := range []string{"AND", "OR", "and", "or"} {
			node, err := ParseDSL(`"` + kw + `"`)
			if err != nil {
				t.Fatalf("ParseDSL(%q) error: %v", `"`+kw+`"`, err)
			}
			leaves := collectLeaves(node)
			if len(leaves) != 1 || leaves[0] != (Expr{Field: "", Op: "=", Value: kw}) {
				t.Fatalf("ParseDSL(%q) leaves = %+v, want single bare %q", `"`+kw+`"`, leaves, kw)
			}
		}
	})

	t.Run("adjacent_empty_quotes_around_AND", func(t *testing.T) {
		node, err := ParseDSL(`""AND""`)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if node.kind != "and" {
			t.Fatalf("root kind = %q, want and", node.kind)
		}
		leaves := collectLeaves(node)
		if len(leaves) != 2 || leaves[0].Value != "" || leaves[1].Value != "" {
			t.Fatalf("leaves = %+v, want two empty bare leaves", leaves)
		}
	})

	t.Run("escaped_quotes_and_backslashes", func(t *testing.T) {
		cases := []struct {
			input string
			want  Expr
		}{
			{`title="hello \"world\""`, Expr{Field: "title", Op: "=", Value: `hello "world"`}},
			{`"hello \"world\""`, Expr{Field: "", Op: "=", Value: `hello "world"`}},
			{`title="a\\b"`, Expr{Field: "title", Op: "=", Value: `a\b`}},
			{`title="trailing\\"`, Expr{Field: "title", Op: "=", Value: `trailing\`}},
			{`title="C:\temp"`, Expr{Field: "title", Op: "=", Value: `C:\temp`}},
			{`title==""`, Expr{Field: "title", Op: "==", Value: ""}},
			{`title="foo (bar) AND baz"`, Expr{Field: "title", Op: "=", Value: "foo (bar) AND baz"}},
		}
		for _, tc := range cases {
			node, err := ParseDSL(tc.input)
			if err != nil {
				t.Fatalf("ParseDSL(%s) error: %v", tc.input, err)
			}
			leaves := collectLeaves(node)
			if len(leaves) != 1 || leaves[0] != tc.want {
				t.Fatalf("ParseDSL(%s) leaves = %+v, want [%+v]", tc.input, leaves, tc.want)
			}
		}
	})

	t.Run("unclosed_quotes_rejected", func(t *testing.T) {
		for _, bad := range []string{
			`"unclosed`,
			`domain="unclosed`,
			`a AND "unclosed`,
			`title="escaped\"`,
			`domain=foo"bar`,
		} {
			if err := ValidateDSL(bad); err == nil {
				t.Errorf("ValidateDSL(%s) = nil, want unclosed quote error", bad)
			}
		}
	})
}

func TestDSLParserEnforcesLimitsDirectly(t *testing.T) {
	// Even if tokens are constructed directly without tokenize(), dslParser enforces both caps.
	deepToks := make([]tok, 0, (maxDSLDepth+1)*2+2)
	for i := 0; i < maxDSLDepth+1; i++ {
		deepToks = append(deepToks, tok{kind: tkLP})
	}
	e := Expr{Field: "", Op: "=", Value: "a"}
	deepToks = append(deepToks, tok{kind: tkBare, expr: &e})
	for i := 0; i < maxDSLDepth+1; i++ {
		deepToks = append(deepToks, tok{kind: tkRP})
	}
	deepToks = append(deepToks, tok{kind: tkEOF})
	if _, err := (&dslParser{tokens: deepToks}).parseOr(); err == nil {
		t.Fatal("dslParser should reject depth > maxDSLDepth")
	}

	manyToks := make([]tok, 0, (maxDSLLeaves+1)*2)
	for i := 0; i < maxDSLLeaves+1; i++ {
		if i > 0 {
			manyToks = append(manyToks, tok{kind: tkOr})
		}
		leaf := Expr{Field: "", Op: "=", Value: "a"}
		manyToks = append(manyToks, tok{kind: tkBare, expr: &leaf})
	}
	manyToks = append(manyToks, tok{kind: tkEOF})
	if _, err := (&dslParser{tokens: manyToks}).parseOr(); err == nil {
		t.Fatal("dslParser should reject leaves > maxDSLLeaves")
	}
}

func TestDSLNewErrorsSplitAgentAndDisplayText(t *testing.T) {
	deep := strings.Repeat("(", maxDSLDepth+1) + "a" + strings.Repeat(")", maxDSLDepth+1)
	many := strings.TrimSuffix(strings.Repeat("a OR ", maxDSLLeaves+1), " OR ")

	assertAgentTextSplit(t, []agentTextCase{
		{"unclosed_quote", ValidateDSL(`"abc`), `DSL 语法错误：缺少闭合双引号 '"'`},
		{"nesting_too_deep", ValidateDSL(deep), fmt.Sprintf("DSL 语法错误：括号嵌套过深（最多 %d 层）", maxDSLDepth)},
		{"too_many_clauses", ValidateDSL(many), fmt.Sprintf("DSL 语法错误：条件数量过多（最多 %d 个）", maxDSLLeaves)},
	})
}
