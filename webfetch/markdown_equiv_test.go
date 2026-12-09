package webfetch

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// Exact copies of the pre-optimization htmlToMarkdown and extractRecon (from norma v0.4.4)
// used to verify byte-for-byte equivalence across fixed pages, edge cases, and fuzz inputs.
var (
	refReWS         = regexp.MustCompile(`[ \t]+`)
	refReLineTrim   = regexp.MustCompile(` *\n *`)
	refReBlankLines = regexp.MustCompile(`\n{2,}`)
)

func refHTMLToMarkdown(doc *html.Node) string {
	var b strings.Builder
	refRenderNode(&b, doc)
	s := refReWS.ReplaceAllString(b.String(), " ")
	s = refReLineTrim.ReplaceAllString(s, "\n")
	s = refReBlankLines.ReplaceAllString(s, "\n")
	return strings.TrimSpace(s)
}

func refRenderNode(b *strings.Builder, n *html.Node) {
	switch n.Type {
	case html.TextNode:
		b.WriteString(strings.ReplaceAll(n.Data, "\n", " "))
		return
	case html.ElementNode:
		if skipMarkdown[n.Data] {
			return
		}
	default:
		if n.Type != html.DocumentNode {
			return
		}
	}
	tag := ""
	if n.Type == html.ElementNode {
		tag = n.Data
	}
	switch tag {
	case "h1", "h2", "h3", "h4", "h5", "h6":
		b.WriteString("\n\n" + strings.Repeat("#", int(tag[1]-'0')) + " ")
		refRenderChildren(b, n)
		b.WriteString("\n\n")
	case "title":
		b.WriteString("\n\n# ")
		refRenderChildren(b, n)
		b.WriteString("\n\n")
	case "p", "div", "section", "article", "header", "footer", "main", "ul", "ol", "table", "tr", "blockquote":
		b.WriteString("\n\n")
		refRenderChildren(b, n)
		b.WriteString("\n\n")
	case "br":
		b.WriteString("\n")
	case "hr":
		b.WriteString("\n\n---\n\n")
	case "li":
		b.WriteString("\n- ")
		refRenderChildren(b, n)
	case "a":
		var inner strings.Builder
		refRenderChildren(&inner, n)
		text := strings.TrimSpace(inner.String())
		if href := attr(n, "href"); href != "" && text != "" {
			fmt.Fprintf(b, "[%s](%s)", text, href)
		} else {
			b.WriteString(text)
		}
	case "img":
		if src := attr(n, "src"); src != "" {
			fmt.Fprintf(b, "![%s](%s)", attr(n, "alt"), src)
		}
	case "strong", "b":
		b.WriteString("**")
		refRenderChildren(b, n)
		b.WriteString("**")
	case "em", "i":
		b.WriteString("*")
		refRenderChildren(b, n)
		b.WriteString("*")
	case "code":
		b.WriteString("`")
		refRenderChildren(b, n)
		b.WriteString("`")
	case "pre":
		var inner strings.Builder
		refTextOnly(&inner, n)
		b.WriteString("\n\n```\n" + strings.TrimSpace(inner.String()) + "\n```\n\n")
	default:
		refRenderChildren(b, n)
	}
}

func refRenderChildren(b *strings.Builder, n *html.Node) {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		refRenderNode(b, c)
	}
}

func refTextOnly(b *strings.Builder, n *html.Node) {
	if n.Type == html.TextNode {
		b.WriteString(n.Data)
		return
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		refTextOnly(b, c)
	}
}

func refOneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

func refDescribeForm(form *html.Node) string {
	method := strings.ToUpper(attr(form, "method"))
	if method == "" {
		method = "GET"
	}
	var inputs []string
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "input", "textarea", "select":
				typ := attr(n, "type")
				if typ == "" {
					typ = n.Data
				}
				desc := attr(n, "name") + "(" + typ
				if typ == "hidden" {
					if v := attr(n, "value"); v != "" {
						desc += "=" + refOneLine(v, 60)
					}
				}
				inputs = append(inputs, desc+")")
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(form)
	return fmt.Sprintf("%s %s → %s", method, attr(form, "action"), strings.Join(inputs, " "))
}

func refExtractRecon(doc *html.Node) string {
	var comments, scriptSrcs, inlineEndpoints, forms, metas, links []string
	seenLink := map[string]bool{}
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		switch n.Type {
		case html.CommentNode:
			if c := refOneLine(n.Data, 300); c != "" {
				comments = append(comments, c)
			}
		case html.ElementNode:
			switch n.Data {
			case "script":
				if src := attr(n, "src"); src != "" {
					scriptSrcs = append(scriptSrcs, src)
				} else {
					var body strings.Builder
					refTextOnly(&body, n)
					for _, m := range reEndpoint.FindAllStringSubmatch(body.String(), 40) {
						inlineEndpoints = append(inlineEndpoints, m[1])
					}
				}
			case "form":
				forms = append(forms, refDescribeForm(n))
			case "meta":
				name := attr(n, "name")
				if name == "" {
					name = attr(n, "property")
				}
				if content := attr(n, "content"); name != "" && content != "" {
					metas = append(metas, name+"="+refOneLine(content, 120))
				}
			case "a", "link":
				if h := attr(n, "href"); h != "" && !seenLink[h] {
					seenLink[h] = true
					links = append(links, h)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	var b strings.Builder
	b.WriteString("=== RECON ===")
	reconSection(&b, "COMMENTS", comments)
	reconSection(&b, "SCRIPTS (src)", dedup(scriptSrcs))
	reconSection(&b, "INLINE ENDPOINTS", dedup(inlineEndpoints))
	reconSection(&b, "FORMS", forms)
	reconSection(&b, "META", metas)
	reconSection(&b, "LINKS", capSlice(links, 100))
	if b.Len() == len("=== RECON ===") {
		return ""
	}
	return b.String()
}

func TestHTMLToMarkdownAndReconSameAsReference(t *testing.T) {
	cases := []struct {
		name, src string
	}{
		{"rows2M", rowsPage},
		{"article2M", articlePage},
		{"empty", ""},
		{"whitespace_only", "  \t\n\r\u00a0 \n\t "},
		{"nbsp_and_cr", "<p>a\r\n  \t \r\n\u00a0b</p><pre>  line1\n\tline2\r\n</pre>"},
		{"links_edge", `<a href="/x">   </a><a href="">text</a><a href="/y">  hi <b>bold</b>  </a><img src="/i.png" alt="a"><img src="">`},
		{"forms_edge", `<form method="pOst" action="/a"><input type="hidden" name="k" value="  日本語  ` + strings.Repeat("あ", 30) + `  "><textarea name="t"></textarea><select name="s"></select></form>`},
		{"scripts_and_comments", `<!-- ` + strings.Repeat("x y\t\n", 100) + ` --><script>var x=1+2;</script><script>fetch("/api/a")</script><meta property="og:title" content="` + strings.Repeat("語 ", 100) + `">`},
		{"unicode_method", `<form method="ıi" action="/u"><input name="x"></form>`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := parsePage(t, tc.src)
			if got, want := htmlToMarkdown(doc), refHTMLToMarkdown(doc); got != want {
				t.Fatalf("htmlToMarkdown differs\n got: %q\nwant: %q", got, want)
			}
			if got, want := extractRecon(doc), refExtractRecon(doc); got != want {
				t.Fatalf("extractRecon differs\n got: %q\nwant: %q", got, want)
			}
		})
	}
}

func TestHTMLToMarkdownAllocsBounded(t *testing.T) {
	doc := parsePage(t, articlePage)
	allocs := testing.AllocsPerRun(3, func() {
		_ = htmlToMarkdown(doc)
	})
	// Pre-optimization did ~77,000 allocs on article2M; single-buffer rendering must stay tiny.
	if allocs > 50 {
		t.Fatalf("htmlToMarkdown(article2M) allocs = %.0f, want <= 50", allocs)
	}
}

func FuzzHTMLToMarkdownAndReconSameAsReference(f *testing.F) {
	for _, seed := range []string{
		page,
		`<p>  hello \t\n\n  world  </p><a href="/x">  <span>link</span> </a><pre>  a\nb  </pre>`,
		`<!-- comment \t\n with spaces --><form method="post" action="/s"><input type="hidden" name="h" value="v1   v2"></form>`,
		`<script>var a="https://example.com/x"; var b='/api/v1/ok';</script>`,
		"a\r\n \t\n\u00a0\u3000b\xffc",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		doc, err := html.Parse(strings.NewReader(raw))
		if err != nil {
			return
		}
		if got, want := htmlToMarkdown(doc), refHTMLToMarkdown(doc); got != want {
			t.Fatalf("htmlToMarkdown mismatch for %q:\n got=%q\nwant=%q", raw, got, want)
		}
		if got, want := extractRecon(doc), refExtractRecon(doc); got != want {
			t.Fatalf("extractRecon mismatch for %q:\n got=%q\nwant=%q", raw, got, want)
		}
	})
}
