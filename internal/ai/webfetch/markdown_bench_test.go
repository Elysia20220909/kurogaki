package webfetch

import (
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// ベンチの入力は、取得の上限（maxFetchBytes = 2 MiB）いっぱいの HTML に固定する。
// 乱数や外の資料は使わない（同じ入力を毎回作る）。
//
//   - rowsPage: 同じ形の行の繰り返し（リンク、空白の多い段落、フォーム、インラインの script）。
//   - articlePage: 文書らしいページ（見出し、入れ子のリスト、表、pre、強調、実体参照、日本語、改行と字下げ）。
var (
	rowsPage    = fillTo(maxFetchBytes, rowsHead, rowsRow, "</body></html>")
	articlePage = fillTo(maxFetchBytes, articleHead, articleSection, "</main></body></html>")
)

const (
	rowsHead = "<html><head><title>t</title><script>var a='/api/x';</script></head><body>"
	rowsRow  = `<div class="row"><a href="/item/%d">Item</a><p>Some   text   here with   spaces</p><form action="/login" method="post"><input name="u"><input name="p" type="password"></form><script>fetch("/api/v1/items")</script></div>` + "\n"

	articleHead = "<!doctype html>\n<html>\n  <head>\n    <title>  Guide  </title>\n    <meta name=\"generator\" content=\"Acme 1.2\">\n    <style>body{margin:0}</style>\n  </head>\n  <body>\n  <!-- build 42 -->\n  <main>\n"

	articleSection = `    <section id="s%d">
      <h2>Section %d &amp; more</h2>
      <p>
        日本語の段落です。  This   paragraph has <b>bold</b>, <em>emphasis</em>,
        <code>inline code</code> and a <a href="/docs/%d">link
        that wraps</a>.<br>Second line&nbsp;here.
      </p>
      <ul>
        <li>first <i>item</i></li>
        <li>second
          <ol><li>nested a</li><li>nested <strong>b</strong></li></ol>
        </li>
      </ul>
      <table><tr><th>key</th><th>value</th></tr><tr><td>a</td><td>1</td></tr></table>
      <pre><code>func main() {
	println("hi")
}</code></pre>
      <blockquote>quoted <img src="/i/%d.png" alt="pic"> text</blockquote>
      <hr>
      <noscript>enable js</noscript><svg><text>x</text></svg>
    </section>
`
)

// fillTo は、head、番号を振った body の繰り返し、tail をつなぎ、size バイトを超えない最大の長さにする。
func fillTo(size int, head, body, tail string) string {
	var b strings.Builder
	b.WriteString(head)
	for i := 0; ; i++ {
		row := strings.ReplaceAll(body, "%d", strconv.Itoa(i))
		if b.Len()+len(row)+len(tail) > size {
			break
		}
		b.WriteString(row)
	}
	b.WriteString(tail)
	return b.String()
}

func parsePage(tb testing.TB, s string) *html.Node {
	tb.Helper()
	doc, err := html.Parse(strings.NewReader(s))
	if err != nil {
		tb.Fatal(err)
	}
	return doc
}

// 変換だけ（html.Parse は外の部品なので、別に測る）。
func BenchmarkHTMLToMarkdown(b *testing.B) {
	for _, tc := range []struct {
		name, page string
	}{{"rows2M", rowsPage}, {"article2M", articlePage}} {
		b.Run(tc.name, func(b *testing.B) {
			doc := parsePage(b, tc.page)
			b.SetBytes(int64(len(tc.page)))
			b.ReportAllocs()
			for b.Loop() {
				_ = htmlToMarkdown(doc)
			}
		})
	}
}

func BenchmarkExtractRecon(b *testing.B) {
	for _, tc := range []struct {
		name, page string
	}{{"rows2M", rowsPage}, {"article2M", articlePage}} {
		b.Run(tc.name, func(b *testing.B) {
			doc := parsePage(b, tc.page)
			b.SetBytes(int64(len(tc.page)))
			b.ReportAllocs()
			for b.Loop() {
				_ = extractRecon(doc)
			}
		})
	}
}

// 道具の中と同じ順の、解析から変換と RECON まで（ディスパッチ経由 vs 従来 DOM）。
func BenchmarkParseMarkdownRecon(b *testing.B) {
	for _, tc := range []struct {
		name, page string
	}{{"rows2M", rowsPage}, {"article2M", articlePage}} {
		raw := []byte(tc.page)
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			for b.Loop() {
				_, _ = parseHTMLAndReconDispatch(raw, true)
			}
		})
		b.Run(tc.name+"/dom_ref", func(b *testing.B) {
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			for b.Loop() {
				doc, _ := html.Parse(strings.NewReader(tc.page))
				_ = htmlToMarkdown(doc)
				_ = extractRecon(doc)
			}
		})
	}
}
