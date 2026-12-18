package webfetch

import (
	"strings"
	"testing"
)

func TestStreamingDispatchMatchesDOMOnAllFixtures(t *testing.T) {
	cases := []struct {
		name, src string
	}{
		{"norma_page", page},
		{"rows2M", rowsPage},
		{"article2M", articlePage},
		{"empty", ""},
		{"whitespace_only", "  \t\n\r\u00a0 \n\t "},
		{"nbsp_and_cr", "<p>a\r\n  \t \r\n\u00a0b</p><pre>  line1\n\tline2\r\n</pre>"},
		{"links_edge", `<a href="/x">   </a><a href="">text</a><a href="/y">  hi <b>bold</b>  </a><img src="/i.png" alt="a"><img src="">`},
		{"forms_edge", `<form method="pOst" action="/a"><input type="hidden" name="k" value="  日本語  ` + strings.Repeat("あ", 30) + `  "><textarea name="t"></textarea><select name="s"></select></form>`},
		{"scripts_and_comments", `<!-- ` + strings.Repeat("x y\t\n", 100) + ` --><script>var x=1+2;</script><script>fetch("/api/a")</script><meta property="og:title" content="` + strings.Repeat("語 ", 100) + `">`},
		{"unicode_method", `<form method="ıi" action="/u"><input name="x"></form>`},
		{"non_alpha_lt", `<0> <= 1`},
		{"bogus_comments", `<!0><?xml version="1.0"?><p>ok</p>`},
		{"unmatched_close", `0</div>0`},
		{"entities", `<p>&amp;&lt;&gt;&quot;&#39;&apos;&nbsp;&mdash;&#8212;</p><a href="/q?a=1&amp;b=2">ok</a>`},
		{"broken_attr_nameless_eq", `<form><input =""nAme="0"></form>`},
		{"broken_attr_unseparated_quote", `<form><input type="text"name="x"></form>`},
		{"orphan_table_row", `0<tr>0</tr>`},
		{"truncated_doctype", `<!doCtYpe`},
		{"invalid_utf8_vtab", "\xdd\v"},
		{"non_void_self_close", `<B/>`},
		{"invalid_utf8_comment", "<!--\x88-->"},
		{"fake_script_close", `<sCript></sCript0>0`},
		{"malformed_numeric_entity", `&#0A0;`},
		{"malformed_fallback", `<table>bad text<tr><td><a><b>unclosed`},
	}
	for _, tc := range cases {
		for _, withRecon := range []bool{false, true} {
			wantMD, wantRecon := parseHTMLAndReconDOM([]byte(tc.src), withRecon)
			gotMD, gotRecon := parseHTMLAndReconDispatch([]byte(tc.src), withRecon)
			if gotMD != wantMD {
				t.Fatalf("%s (recon=%v): markdown differs\n got: %q\nwant: %q", tc.name, withRecon, gotMD, wantMD)
			}
			if gotRecon != wantRecon {
				t.Fatalf("%s (recon=%v): recon differs\n got: %q\nwant: %q", tc.name, withRecon, gotRecon, wantRecon)
			}
		}
	}
}

func FuzzStreamingDispatchMatchesDOM(f *testing.F) {
	f.Add(page)
	f.Add(`<p>  hello \t\n\n  world  </p><a href="/x">  <span>link</span> </a><pre>  a\nb  </pre>`)
	f.Add(`<!-- comment --><form method="post" action="/s"><input type="hidden" name="h" value="v1   v2"></form>`)
	f.Add(`<script>var a="https://example.com/x"; var b='/api/v1/ok';</script>`)
	f.Add("<table>loose<tr><td><a href=\"/\">1</a><div>2</div></td></tr></table>")
	f.Fuzz(func(t *testing.T, raw string) {
		for _, withRecon := range []bool{false, true} {
			wantMD, wantRecon := parseHTMLAndReconDOM([]byte(raw), withRecon)
			gotMD, gotRecon := parseHTMLAndReconDispatch([]byte(raw), withRecon)
			if gotMD != wantMD {
				t.Fatalf("markdown differs (recon=%v) on %q:\n got=%q\nwant=%q", withRecon, raw, gotMD, wantMD)
			}
			if gotRecon != wantRecon {
				t.Fatalf("recon differs (recon=%v) on %q:\n got=%q\nwant=%q", withRecon, raw, gotRecon, wantRecon)
			}
		}
	})
}
