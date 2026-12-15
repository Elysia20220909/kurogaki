// Package webfetch は、エージェントの WebFetch の道具です。
//
// github.com/Autumn-27/norma v0.4.4 の tool/webfetch.go を写したものです（Copyright 2026 Autumn-27、
// Apache License 2.0。全文は、このフォルダーの LICENSE-APACHE-2.0）。liminwall で変えたのは 2 点です。
//
// 1 つ目。norma は、プロキシを通した取得が特定のエラーで失敗すると、プロキシを
// 通さずに取り直します。取り直しは記録プロキシの判定（許可ルール、所有の確認、サーバー自身の側の
// アドレス）を通らず、記録にも残りません（#177）。ここでは、その取り直しを外しています。
//
// 2 つ目。norma は、プロキシのアドレスを読めないと、プロキシなしとして直接つなぎます。ここでは、
// 設定したアドレスを使えないときは取得せず、エラーを返します。
//
// 道具の名前、説明、引数、出力は、norma のものと同じに保ちます（エージェントが読むため）。
// equivalence_test.go が、norma の道具と突き合わせて確かめます。norma を上げたときにこのテストが
// 落ちたら、差分をこのファイルに取り込みます。
package webfetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/net/html"
)

// Config tunes the network behavior of a WebFetch tool.
type Config struct {
	// Proxy, when set, routes requests through this http(s) proxy URL. Empty = direct.
	Proxy string
	// CACert, when set, is a path to a PEM CA certificate added to the system
	// trust pool. This lets WebFetch *verify* HTTPS fetched through a MITM/recording
	// proxy that re-signs certificates with its own CA — the proper alternative to
	// InsecureTLS, keeping verification on for every other connection. Preferred
	// over InsecureTLS; ignored when InsecureTLS is set.
	CACert string
	// InsecureTLS skips TLS certificate verification entirely (equivalent to
	// curl -k). A blunt fallback when no CA cert is available; prefer CACert.
	InsecureTLS bool
}

// New builds the WebFetch tool: fetches a URL over HTTP(S) and returns
// its content as Markdown (HTML is parsed and rendered; non-HTML is returned
// as-is). With extract=true it also appends a RECON section that preserves the
// signal HTML→Markdown normally discards — comments, <script> sources, inline
// endpoints, forms/inputs (including hidden) and meta tags — useful for security
// reconnaissance. cfg optionally routes requests through a proxy and/or skips
// TLS verification (see Config). It is network-facing, so it is not part
// of DefaultTools and requires permission to run.
func New(cfg Config) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "WebFetch",
		Description: "Fetches an HTTP(S) HTML page, documentation page, or API response and returns it as Markdown. Do not use this tool for static assets, including JavaScript, CSS, source maps, images, fonts, audio, or video—even if their URLs are found in a fetched page or explicitly requested. Fetch the owning page instead. Set `extract=true` to list comments, scripts, stylesheets, endpoints, forms, links, and meta tags. Listed asset URLs are for inspection only and must not be fetched. Large responses may be truncated. This makes an external network request.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":     map[string]any{"type": "string", "description": "The absolute http(s) URL to fetch. JS/CSS/static-asset suffix URLs are not allowed."},
				"extract": map[string]any{"type": "boolean", "description": "When true, append a RECON section preserving HTML comments, <script src>, inline-script endpoints, forms/inputs (including hidden), links and meta tags. Default false."},
			},
			"required": []any{"url"},
		},
		// Network access is open-world: require approval rather than auto-allow.
		Permissions: func(_ context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
			var in struct {
				URL string `json:"url"`
			}
			_ = json.Unmarshal(input, &in)
			return permission.AskUser("fetch external URL: " + in.URL)
		},
		Run: webFetchRunner(cfg),
	})
}

const maxFetchBytes = 2 << 20 // 2 MiB

// newFetchClient returns an HTTP client honoring the proxy / TLS config.
func newFetchClient(cfg Config) *http.Client {
	if cfg.Proxy == "" && !cfg.InsecureTLS && cfg.CACert == "" {
		return &http.Client{}
	}
	tr := &http.Transport{}
	if cfg.Proxy != "" {
		if pu, err := url.Parse(cfg.Proxy); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	switch {
	case cfg.InsecureTLS:
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	case cfg.CACert != "":
		// Trust the proxy's CA in addition to the system roots, so certs it
		// re-signs verify while every other connection stays fully checked.
		if pem, err := os.ReadFile(cfg.CACert); err == nil {
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	return &http.Client{Transport: tr}
}

// staticAssetExts are file extensions WebFetch refuses: linked resources (scripts,
// styles, source maps, images, fonts, media, wasm) that are not page content.
var staticAssetExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".css": true, ".map": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".webp": true, ".avif": true, ".ico": true, ".bmp": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".wasm": true, ".mp4": true, ".webm": true, ".mp3": true, ".wav": true, ".ogg": true,
}

// staticAssetExt returns the offending extension (with dot) if rawURL points at a
// static asset, or "" otherwise. The query string and fragment are ignored, so
// "/app.js?v=3" is still caught.
func staticAssetExt(rawURL string) string {
	path := rawURL
	if u, err := url.Parse(rawURL); err == nil {
		path = u.Path
	}
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		path = path[i+1:] // last segment only
	}
	dot := strings.LastIndexByte(path, '.')
	if dot < 0 {
		return ""
	}
	if ext := strings.ToLower(path[dot:]); staticAssetExts[ext] {
		return ext
	}
	return ""
}

func webFetchRunner(cfg Config) func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	// norma は、ここでプロキシを通さないクライアントも作り、取得に失敗すると取り直す。
	// liminwall では作らない。プロキシを設定したら、通信はすべてそこを通す。
	client := newFetchClient(cfg)
	// プロキシを設定したのに使えないときは、直接つながずに断る（norma は、何も言わずに直接つなぐ）。
	proxyErr := ""
	if cfg.Proxy != "" {
		if pu, err := url.Parse(cfg.Proxy); err != nil || pu.Host == "" {
			proxyErr = "Error: WebFetch is set to use a proxy, but the proxy address is not usable; nothing was fetched"
		}
	}
	return func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
		if proxyErr != "" {
			return actool.Errorf(proxyErr), nil
		}
		var in struct {
			URL     string `json:"url"`
			Extract bool   `json:"extract"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Result{}, err
		}
		if !strings.HasPrefix(in.URL, "http://") && !strings.HasPrefix(in.URL, "https://") {
			return actool.Errorf("Error: url must start with http:// or https://"), nil
		}
		if ext := staticAssetExt(in.URL); ext != "" {
			return actool.Errorf("Error: WebFetch does not fetch static assets (" + ext + " file). It reads HTML pages, documentation, and API responses — not linked resources like scripts, styles, images, or fonts. Fetch the page that references this asset instead."), nil
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, in.URL, nil)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		req.Header.Set("user-agent", "norma/0.4")
		resp, err := client.Do(req)
		if err != nil {
			return actool.Errorf("Error fetching URL: " + err.Error()), nil
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes))

		header := fmt.Sprintf("[%d %s] %s\n", resp.StatusCode, http.StatusText(resp.StatusCode), in.URL)
		// Cheap fingerprint signal that HTML→Markdown would otherwise hide.
		if sv := resp.Header.Get("Server"); sv != "" {
			header += "Server: " + sv + "\n"
		}
		if xp := resp.Header.Get("X-Powered-By"); xp != "" {
			header += "X-Powered-By: " + xp + "\n"
		}

		var out string
		if strings.Contains(strings.ToLower(resp.Header.Get("content-type")), "html") {
			doc, perr := html.Parse(bytes.NewReader(body))
			if perr != nil { // html.Parse is lenient; this is effectively unreachable
				out = string(body)
			} else {
				out = htmlToMarkdown(doc)
				if in.Extract {
					if recon := extractRecon(doc); recon != "" {
						out += "\n\n" + recon
					}
				}
			}
		} else {
			out = string(body)
		}
		return actool.Text(truncate(header+strings.TrimSpace(out), 50000)), nil
	}
}

var (
	// reEndpoint matches quoted absolute URLs and root-relative paths in inline JS.
	reEndpoint = regexp.MustCompile("[\"'`](https?://[^\"'`\\s]+|/[A-Za-z0-9._~$&'()*+,;=:@%/?#\\[\\]-]{2,})[\"'`]")
)

var headingPrefixes = [7]string{"", "\n\n# ", "\n\n## ", "\n\n### ", "\n\n#### ", "\n\n##### ", "\n\n###### "}

// skipMarkdown are elements whose subtree carries no readable prose.
var skipMarkdown = map[string]bool{"script": true, "style": true, "noscript": true, "svg": true, "template": true}

var mdBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 8192)
		return &b
	},
}

// htmlToMarkdown renders the visible content of a parsed document as Markdown.
// Text nodes are already entity-decoded by the parser, so no unescaping is needed.
func htmlToMarkdown(doc *html.Node) string {
	bp := mdBufPool.Get().(*[]byte)
	buf := (*bp)[:0]
	renderNode(&buf, doc)
	out := collapseMarkdownWS(buf)
	// collapseMarkdownWS already strips leading/trailing ' ', '\t', '\n'.
	// Only invoke bytes.TrimSpace when an edge byte could be another Unicode/ASCII whitespace (e.g. \r, \v, \f, NBSP).
	if n := len(out); n > 0 && (out[0] <= ' ' || out[0] >= utf8.RuneSelf || out[n-1] <= ' ' || out[n-1] >= utf8.RuneSelf) {
		out = bytes.TrimSpace(out)
	}
	res := string(out)
	if cap(buf) <= 8<<20 {
		*bp = buf[:0]
		mdBufPool.Put(bp)
	}
	return res
}

// collapseMarkdownWS applies the exact byte-for-byte equivalent of:
//
//	reWS([ \t]+ → " "), reLineTrim( *\n * → "\n"), reBlankLines(\n{2,} → "\n")
//
// in a single in-place linear scan (output length is always <= len(b)).
func collapseMarkdownWS(b []byte) []byte {
	out := b[:0]
	hasOut := false
	pendingSpace := false
	pendingNL := false
	for _, c := range b {
		switch c {
		case ' ', '\t':
			if hasOut && !pendingNL {
				pendingSpace = true
			}
		case '\n':
			if hasOut {
				pendingNL = true
				pendingSpace = false
			}
		default:
			if pendingNL {
				out = append(out, '\n')
				pendingNL = false
			} else if pendingSpace {
				out = append(out, ' ')
				pendingSpace = false
			}
			out = append(out, c)
			hasOut = true
		}
	}
	return out
}

func appendTextSpaces(b *[]byte, s string) {
	for {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			*b = append(*b, s...)
			return
		}
		*b = append(*b, s[:i]...)
		*b = append(*b, ' ')
		s = s[i+1:]
	}
}

func renderNode(b *[]byte, n *html.Node) {
	switch n.Type {
	case html.TextNode:
		appendTextSpaces(b, n.Data)
		return
	case html.ElementNode:
		switch n.Data {
		case "script", "style", "noscript", "svg", "template":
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
		*b = append(*b, headingPrefixes[tag[1]-'0']...)
		renderChildren(b, n)
		*b = append(*b, '\n', '\n')
	case "title":
		*b = append(*b, "\n\n# "...)
		renderChildren(b, n)
		*b = append(*b, '\n', '\n')
	case "p", "div", "section", "article", "header", "footer", "main", "ul", "ol", "table", "tr", "blockquote":
		*b = append(*b, '\n', '\n')
		renderChildren(b, n)
		*b = append(*b, '\n', '\n')
	case "br":
		*b = append(*b, '\n')
	case "hr":
		*b = append(*b, "\n\n---\n\n"...)
	case "li":
		*b = append(*b, "\n- "...)
		renderChildren(b, n)
	case "a":
		start := len(*b)
		renderChildren(b, n)
		trimmed := bytes.TrimSpace((*b)[start:])
		tlen := len(trimmed)
		copy((*b)[start:], trimmed)
		if href := attr(n, "href"); href != "" && tlen > 0 {
			need := start + 1 + tlen + 2 + len(href) + 1
			if cap(*b) < need {
				grown := make([]byte, need, max(need, cap(*b)*2))
				copy(grown, (*b)[:start+tlen])
				*b = grown
			} else {
				*b = (*b)[:need]
			}
			copy((*b)[start+1:start+1+tlen], (*b)[start:start+tlen])
			(*b)[start] = '['
			pos := start + 1 + tlen
			(*b)[pos] = ']'
			(*b)[pos+1] = '('
			copy((*b)[pos+2:], href)
			(*b)[pos+2+len(href)] = ')'
		} else {
			*b = (*b)[:start+tlen]
		}
	case "img":
		if src := attr(n, "src"); src != "" {
			*b = append(*b, '!', '[')
			*b = append(*b, attr(n, "alt")...)
			*b = append(*b, ']', '(')
			*b = append(*b, src...)
			*b = append(*b, ')')
		}
	case "strong", "b":
		*b = append(*b, '*', '*')
		renderChildren(b, n)
		*b = append(*b, '*', '*')
	case "em", "i":
		*b = append(*b, '*')
		renderChildren(b, n)
		*b = append(*b, '*')
	case "code":
		*b = append(*b, '`')
		renderChildren(b, n)
		*b = append(*b, '`')
	case "pre":
		start := len(*b)
		textOnlyBytes(b, n)
		trimmed := bytes.TrimSpace((*b)[start:])
		tlen := len(trimmed)
		copy((*b)[start:], trimmed)
		const preOpen = "\n\n```\n"
		const preClose = "\n```\n\n"
		need := start + len(preOpen) + tlen + len(preClose)
		if cap(*b) < need {
			grown := make([]byte, need, max(need, cap(*b)*2))
			copy(grown, (*b)[:start+tlen])
			*b = grown
		} else {
			*b = (*b)[:need]
		}
		copy((*b)[start+len(preOpen):start+len(preOpen)+tlen], (*b)[start:start+tlen])
		copy((*b)[start:], preOpen)
		copy((*b)[start+len(preOpen)+tlen:], preClose)
	default:
		renderChildren(b, n)
	}
}

func renderChildren(b *[]byte, n *html.Node) {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		renderNode(b, c)
	}
}

// extractRecon walks the document for security-relevant signal that Markdown
// rendering drops: comments, script sources, inline endpoints, forms, meta, links.
func extractRecon(doc *html.Node) string {
	var comments, scriptSrcs, inlineEndpoints, forms, metas []string
	links := make([]string, 0, 32)
	seenScript := map[string]struct{}{}
	seenEndpoint := map[string]struct{}{}
	seenLink := make(map[string]struct{}, 64)
	formIntern := map[string]string{}
	totalUniqueLinks := 0
	var scratch []byte
	var epStarts, epLens [40]uint32

	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		switch n.Type {
		case html.CommentNode:
			if c := oneLine(n.Data, 300); c != "" {
				comments = append(comments, c)
			}
		case html.ElementNode:
			switch n.Data {
			case "script":
				if src := attr(n, "src"); src != "" {
					if _, dup := seenScript[src]; !dup {
						seenScript[src] = struct{}{}
						scriptSrcs = append(scriptSrcs, src)
					}
				} else {
					scratch = scratch[:0]
					textOnlyBytes(&scratch, n)
					if bytes.IndexByte(scratch, '/') >= 0 {
						found := scanEndpointsDispatch(scratch, 40, epStarts[:], epLens[:])
						for k := 0; k < found; k++ {
							st := epStarts[k]
							cand := scratch[st : st+epLens[k]]
							if len(cand) == 0 {
								continue
							}
							if _, dup := seenEndpoint[string(cand)]; !dup {
								s := string(cand)
								seenEndpoint[s] = struct{}{}
								inlineEndpoints = append(inlineEndpoints, s)
							}
						}
					}
				}
			case "form":
				describeFormBytes(&scratch, n)
				if s, ok := formIntern[string(scratch)]; ok {
					forms = append(forms, s)
				} else {
					s = string(scratch)
					formIntern[s] = s
					forms = append(forms, s)
				}
			case "meta":
				name := attr(n, "name")
				if name == "" {
					name = attr(n, "property")
				}
				if content := attr(n, "content"); name != "" && content != "" {
					metas = append(metas, name+"="+oneLine(content, 120))
				}
			case "a", "link":
				if h := attr(n, "href"); h != "" {
					if _, dup := seenLink[h]; !dup {
						seenLink[h] = struct{}{}
						totalUniqueLinks++
						if len(links) < 100 {
							links = append(links, h)
						}
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)

	if totalUniqueLinks > 100 {
		links = append(links, fmt.Sprintf("… (%d more)", totalUniqueLinks-100))
	}

	var b strings.Builder
	b.WriteString("=== RECON ===")
	reconSection(&b, "COMMENTS", comments)
	reconSection(&b, "SCRIPTS (src)", scriptSrcs)
	reconSection(&b, "INLINE ENDPOINTS", inlineEndpoints)
	reconSection(&b, "FORMS", forms)
	reconSection(&b, "META", metas)
	reconSection(&b, "LINKS", links)
	if b.Len() == len("=== RECON ===") {
		return "" // nothing worth reporting
	}
	return b.String()
}

// describeFormBytes writes a <form> summary as "METHOD action → name(type[=value]) …" into *buf.
// Hidden inputs keep their value (CSRF tokens, parameter defaults matter in recon).
func describeFormBytes(buf *[]byte, form *html.Node) {
	*buf = (*buf)[:0]
	method := attr(form, "method")
	if method == "" {
		*buf = append(*buf, "GET"...)
	} else {
		*buf = appendUpperASCII(*buf, method)
	}
	*buf = append(*buf, ' ')
	*buf = append(*buf, attr(form, "action")...)
	*buf = append(*buf, " → "...)
	firstInput := true
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "input", "textarea", "select":
				if !firstInput {
					*buf = append(*buf, ' ')
				}
				firstInput = false
				typ := attr(n, "type")
				if typ == "" {
					typ = n.Data
				}
				*buf = append(*buf, attr(n, "name")...)
				*buf = append(*buf, '(')
				*buf = append(*buf, typ...)
				if typ == "hidden" {
					if v := attr(n, "value"); v != "" {
						*buf = append(*buf, '=')
						*buf = appendOneLine(*buf, v, 60)
					}
				}
				*buf = append(*buf, ')')
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(form)
}

func appendUpperASCII(b []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf {
			return append(b, strings.ToUpper(s[i:])...)
		}
		if 'a' <= c && c <= 'z' {
			c -= 'a' - 'A'
		}
		b = append(b, c)
	}
	return b
}

// --- small helpers ---

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func textOnlyBytes(b *[]byte, n *html.Node) {
	if n.Type == html.TextNode {
		*b = append(*b, n.Data...)
		return
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		textOnlyBytes(b, c)
	}
}

func oneLine(s string, maxLen int) string {
	return string(appendOneLine(make([]byte, 0, min(len(s), maxLen+3)), s, maxLen))
}

func appendOneLine(dst []byte, s string, maxLen int) []byte {
	start := len(dst)
	inSpace := false
	hasOut := false
	for i := 0; i < len(s); {
		var r rune
		var sz int
		if s[i] < utf8.RuneSelf {
			r, sz = rune(s[i]), 1
		} else {
			r, sz = utf8.DecodeRuneInString(s[i:])
		}
		if unicode.IsSpace(r) {
			if hasOut {
				inSpace = true
			}
			i += sz
			continue
		}
		if inSpace {
			if len(dst)-start >= maxLen {
				return append(dst[:start+maxLen], "…"...)
			}
			dst = append(dst, ' ')
			inSpace = false
		}
		if len(dst)-start+sz > maxLen {
			rem := maxLen - (len(dst) - start)
			if rem > 0 {
				dst = append(dst, s[i:i+rem]...)
			}
			return append(dst, "…"...)
		}
		dst = append(dst, s[i:i+sz]...)
		hasOut = true
		i += sz
	}
	return dst
}

func reconSection(b *strings.Builder, title string, items []string) {
	if len(items) == 0 {
		return
	}
	b.WriteString("\n\n## ")
	b.WriteString(title)
	b.WriteByte('\n')
	for _, it := range items {
		b.WriteString("- ")
		b.WriteString(it)
		b.WriteByte('\n')
	}
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	out := in[:0:0]
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func capSlice(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(in[:n:n], fmt.Sprintf("… (%d more)", len(in)-n))
}

// truncate trims s to max bytes, keeping head and tail, with both cuts on rune boundaries.
// norma の tool/helpers.go と同じ。
func truncate(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	half := max / 2
	return cutHead(s, half) + fmt.Sprintf("\n\n... [%d characters truncated] ...\n\n", len(s)-max) + cutTail(s, half)
}

func cutHead(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

func cutTail(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	s = s[len(s)-max:]
	i := 0
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}
