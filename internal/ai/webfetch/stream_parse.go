package webfetch

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
)

type stackTag struct {
	buf [24]byte
	n   uint8
}

func (s stackTag) equals(b []byte) bool {
	return int(s.n) == len(b) && bytes.Equal(s.buf[:s.n], b)
}

func (s stackTag) isP() bool {
	return s.n == 1 && s.buf[0] == 'p'
}

var streamBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 16*1024)
		return &b
	},
}

// parseHTMLAndRecon formats HTML into Markdown plus optional RECON sections.
func parseHTMLAndRecon(raw []byte, withRecon bool) string {
	md, recon := parseHTMLAndReconDispatch(raw, withRecon)
	if !withRecon || recon == "" {
		return md
	}
	if md == "" {
		return recon
	}
	return md + "\n\n" + recon
}

// parseHTMLAndReconDOM is the reference DOM-building implementation matching norma v0.4.4.
func parseHTMLAndReconDOM(raw []byte, withRecon bool) (string, string) {
	doc, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		return string(raw), ""
	}
	md := htmlToMarkdown(doc)
	if !withRecon {
		return md, ""
	}
	return md, extractRecon(doc)
}

func isASCIIAlpha(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// parseHTMLAndReconStreamingGo converts well-formed HTML to Markdown and optional RECON
// metadata in a single zero-DOM linear pass using stdlib AVX2 byte primitives.
// On malformed nesting or edge constructs that depend on HTML5 foster-parenting /
// adoption agency, it returns ok=false so callers fall back transparently to DOM parsing.
func parseHTMLAndReconStreamingGo(src []byte, withRecon bool) (mdOut, reconOut string, ok bool) {
	if len(src) == 0 {
		return "", "", true
	}
	if bytes.IndexByte(src, 0) >= 0 {
		return "", "", false
	}

	bp := streamBufPool.Get().(*[]byte)
	mdRaw := (*bp)[:0]
	if cap(mdRaw) < len(src)/2+256 {
		mdRaw = make([]byte, 0, len(src)/2+256)
	}
	defer func() {
		if cap(mdRaw) <= 8<<20 {
			*bp = mdRaw[:0]
			streamBufPool.Put(bp)
		}
	}()

	var (
		commentsBuf  []byte
		scriptsBuf   []byte
		endpointsBuf []byte
		formsBuf     []byte
		metasBuf     []byte
		linksBuf     []byte
	)
	var (
		seenScript    map[string]struct{}
		seenEndpoint  map[string]struct{}
		seenLink      map[string]struct{}
		uniqueLinks   int
		epStarts      [40]uint32
		epLens        [40]uint32
		inForm        bool
		formFirstItem bool
	)
	if withRecon {
		seenScript = map[string]struct{}{}
		seenEndpoint = map[string]struct{}{}
		seenLink = make(map[string]struct{}, 64)
	}

	var (
		skipDepth  int
		inPre      bool
		preBuf     []byte
		inAnchor   bool
		anchorHref []byte
		anchorBuf  []byte
		attrTmp    []byte
		attrTmp2   []byte
		inTitle    bool
		inTextarea bool
		inTable    int
		inCell     int
		inSVG      int
		openStack  [128]stackTag
		openLen    int
	)

	appendLiteralLT := func() {
		if skipDepth == 0 {
			if inPre {
				preBuf = append(preBuf, '<')
			} else if inAnchor {
				anchorBuf = append(anchorBuf, '<')
			} else {
				mdRaw = append(mdRaw, '<')
			}
		}
	}

	n := len(src)
	i := 0
	for i < n {
		rel := bytes.IndexByte(src[i:], '<')
		var lt int
		if rel < 0 {
			lt = n
		} else {
			lt = i + rel
		}
		if lt > i {
			txt := src[i:lt]
			if inTable > 0 && inCell == 0 && !isAllHTMLWS(txt) {
				return "", "", false
			}
			if skipDepth == 0 {
				var decOK bool
				if inPre {
					preBuf, decOK = appendDecodedText(preBuf, txt, false)
				} else if inAnchor {
					anchorBuf, decOK = appendDecodedText(anchorBuf, txt, true)
				} else {
					mdRaw, decOK = appendDecodedText(mdRaw, txt, true)
				}
				if !decOK {
					return "", "", false
				}
			}
		}
		if lt >= n {
			break
		}
		i = lt

		if i+1 >= n {
			appendLiteralLT()
			i++
			continue
		}

		nextC := src[i+1]
		// Comments and DOCTYPE; bogus <!...> / <?...> produce CommentNode in html.Parse.
		if nextC == '!' {
			if inTitle || inTextarea {
				appendLiteralLT()
				i++
				continue
			}
			if i+4 <= n && src[i+2] == '-' && src[i+3] == '-' {
				start := i + 4
				if start < n && (src[start] == '>' || bytes.HasPrefix(src[start:], []byte("->"))) {
					return "", "", false
				}
				endRel := bytes.Index(src[start:], []byte("-->"))
				if endRel < 0 {
					return "", "", false
				}
				end := start + endRel
				if bytes.Contains(src[start:end], []byte("--!>")) {
					return "", "", false
				}
				if withRecon {
					mark := len(commentsBuf)
					commentsBuf = append(commentsBuf, '-', ' ')
					commentsBuf = appendOneLineHTMLBytes(commentsBuf, normalizeCRTemp(src[start:end]), 300)
					if len(commentsBuf) > mark+2 {
						commentsBuf = append(commentsBuf, '\n')
					} else {
						commentsBuf = commentsBuf[:mark]
					}
				}
				i = end + 3
				continue
			}
			if i+9 < n && equalASCIICI(src[i+2:i+9], "doctype") && (isHTMLSpace(src[i+9]) || src[i+9] == '>') {
				gtRel := bytes.IndexByte(src[i+9:], '>')
				if gtRel < 0 {
					return "", "", false
				}
				i = i + 9 + gtRel + 1
				continue
			}
			return "", "", false
		}
		if nextC == '?' {
			if inTitle || inTextarea {
				appendLiteralLT()
				i++
				continue
			}
			return "", "", false
		}

		isClose := nextC == '/'
		nameStart := i + 1
		if isClose {
			nameStart = i + 2
		}
		if nameStart >= n || !isASCIIAlpha(src[nameStart]) {
			if isClose {
				// `</` followed by non-alpha is a bogus comment in HTML5, or literal inside RCDATA.
				return "", "", false
			}
			// `<` not followed by `!`, `?`, `/`, or ASCII alpha is literal text `'<'` in HTML5.
			appendLiteralLT()
			i++
			continue
		}

		p := nameStart
		for p < n && !isHTMLSpace(src[p]) && src[p] != '>' && src[p] != '/' {
			p++
		}

		var tagBuf [24]byte
		tlen := p - nameStart
		if tlen > len(tagBuf) {
			return "", "", false
		}
		for k := 0; k < tlen; k++ {
			c := src[nameStart+k]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			tagBuf[k] = c
		}
		tag := tagBuf[:tlen]

		if inTitle && !(isClose && tlen == 5 && string(tag) == "title") {
			appendLiteralLT()
			i++
			continue
		}
		if inTextarea && !(isClose && tlen == 8 && string(tag) == "textarea") {
			appendLiteralLT()
			i++
			continue
		}

		gt, attrOK := findTagEnd(src, p)
		if !attrOK {
			return "", "", false
		}
		attrSlice := src[p:gt]
		selfClose := gt > p && src[gt-1] == '/'
		if selfClose && len(attrSlice) > 0 {
			attrSlice = attrSlice[:len(attrSlice)-1]
		}
		i = gt + 1

		isScriptOrStyle := (tlen == 6 && string(tag) == "script") || (tlen == 5 && string(tag) == "style")
		if selfClose && (isClose || (!isVoidHTMLTag(tag) && inSVG == 0 && string(tag) != "svg")) {
			return "", "", false
		}
		if inTable == 0 && isTableStructureTag(tag) && string(tag) != "table" {
			return "", "", false
		}
		if inTable > 0 && inCell == 0 && !isTableStructureTag(tag) && !isScriptOrStyle && string(tag) != "template" {
			return "", "", false
		}

		// Maintain strict tag-nesting discipline for non-void elements so single-pass
		// DFS traversal is guaranteed identical to HTML5 DOM construction.
		if !isScriptOrStyle {
			if isClose {
				if isVoidHTMLTag(tag) || openLen == 0 || !openStack[openLen-1].equals(tag) {
					return "", "", false
				}
				openLen--
			} else if !selfClose && !isVoidHTMLTag(tag) {
				if openLen >= len(openStack) {
					return "", "", false
				}
				if openLen > 0 && openStack[openLen-1].isP() && isBlockHTMLTag(tag) {
					return "", "", false
				}
				openStack[openLen].n = uint8(tlen)
				copy(openStack[openLen].buf[:], tag)
				openLen++
			}
		}

		// Raw-text elements <script>, <style>
		if !isClose && isScriptOrStyle {
			if inPre || inAnchor {
				return "", "", false
			}
			isScript := tag[1] == 'c'
			if !selfClose {
				closePat := "</script"
				if !isScript {
					closePat = "</style"
				}
				closePos := indexASCIICI(src, i, closePat)
				if closePos < 0 {
					return "", "", false
				}
				after := closePos + len(closePat)
				if after >= n || (!isHTMLSpace(src[after]) && src[after] != '>' && src[after] != '/') {
					return "", "", false
				}
				if isScript && bytes.Contains(src[i:closePos], []byte("<!--")) {
					return "", "", false
				}
				closeGt, okEnd := findTagEnd(src, after)
				if !okEnd {
					return "", "", false
				}
				if withRecon && isScript {
					srcRaw, ok := getAttrBytes(attrSlice, "src", &attrTmp)
					if !ok {
						return "", "", false
					}
					if len(srcRaw) > 0 {
						if _, dup := seenScript[string(srcRaw)]; !dup {
							seenScript[string(srcRaw)] = struct{}{}
							scriptsBuf = append(scriptsBuf, '-', ' ')
							scriptsBuf = append(scriptsBuf, srcRaw...)
							scriptsBuf = append(scriptsBuf, '\n')
						}
					} else {
						body := normalizeCRTemp(src[i:closePos])
						if bytes.IndexByte(body, '/') >= 0 {
							found := scanEndpointsDispatch(body, 40, epStarts[:], epLens[:])
							for k := 0; k < found; k++ {
								st := epStarts[k]
								cand := body[st : st+epLens[k]]
								if len(cand) == 0 {
									continue
								}
								if _, dup := seenEndpoint[string(cand)]; !dup {
									seenEndpoint[string(cand)] = struct{}{}
									endpointsBuf = append(endpointsBuf, '-', ' ')
									endpointsBuf = append(endpointsBuf, cand...)
									endpointsBuf = append(endpointsBuf, '\n')
								}
							}
						}
					}
				}
				i = closeGt + 1
			} else if withRecon && isScript {
				srcRaw, ok := getAttrBytes(attrSlice, "src", &attrTmp)
				if !ok {
					return "", "", false
				}
				if len(srcRaw) > 0 {
					if _, dup := seenScript[string(srcRaw)]; !dup {
						seenScript[string(srcRaw)] = struct{}{}
						scriptsBuf = append(scriptsBuf, '-', ' ')
						scriptsBuf = append(scriptsBuf, srcRaw...)
						scriptsBuf = append(scriptsBuf, '\n')
					}
				}
			}
			continue
		}

		// Elements whose Markdown subtree is skipped (RECON still walks elements inside them).
		switch string(tag) {
		case "noscript", "svg", "template":
			if inAnchor {
				return "", "", false
			}
			if isClose {
				if skipDepth == 0 {
					return "", "", false
				}
				skipDepth--
				if string(tag) == "svg" {
					inSVG--
				}
			} else if !selfClose {
				skipDepth++
				if string(tag) == "svg" {
					inSVG++
				}
			}
			continue
		}

		switch string(tag) {
		case "title":
			if !isClose {
				if inTitle || selfClose || inPre || inAnchor {
					return "", "", false
				}
				inTitle = true
			} else {
				inTitle = false
			}
		case "textarea":
			if !isClose {
				if inTextarea || selfClose || inPre || inAnchor {
					return "", "", false
				}
				inTextarea = true
			} else {
				inTextarea = false
			}
		case "table":
			if !isClose && !selfClose {
				inTable++
			} else if isClose {
				if inTable == 0 {
					return "", "", false
				}
				inTable--
			}
		case "td", "th":
			if !isClose && !selfClose {
				inCell++
			} else if isClose {
				if inCell == 0 {
					return "", "", false
				}
				inCell--
			}
		}

		if withRecon {
			if !isClose {
				switch string(tag) {
				case "form":
					if inForm || selfClose {
						return "", "", false
					}
					inForm = true
					formFirstItem = true
					formsBuf = append(formsBuf, '-', ' ')
					method, ok := getAttrBytes(attrSlice, "method", &attrTmp)
					if !ok {
						return "", "", false
					}
					if len(method) == 0 {
						formsBuf = append(formsBuf, "GET"...)
					} else {
						formsBuf = appendUpperASCIIBytes(formsBuf, method)
					}
					formsBuf = append(formsBuf, ' ')
					action, ok := getAttrBytes(attrSlice, "action", &attrTmp)
					if !ok {
						return "", "", false
					}
					formsBuf = append(formsBuf, action...)
					formsBuf = append(formsBuf, " → "...)
				case "input", "textarea", "select":
					if inForm {
						if !formFirstItem {
							formsBuf = append(formsBuf, ' ')
						}
						formFirstItem = false
						nameAttr, ok := getAttrBytes(attrSlice, "name", &attrTmp)
						if !ok {
							return "", "", false
						}
						formsBuf = append(formsBuf, nameAttr...)
						formsBuf = append(formsBuf, '(')
						typ, ok := getAttrBytes(attrSlice, "type", &attrTmp)
						if !ok {
							return "", "", false
						}
						if len(typ) == 0 {
							formsBuf = append(formsBuf, tag...)
							formsBuf = append(formsBuf, ')')
						} else {
							formsBuf = append(formsBuf, typ...)
							if len(typ) == 6 && string(typ) == "hidden" {
								val, ok := getAttrBytes(attrSlice, "value", &attrTmp)
								if !ok {
									return "", "", false
								}
								if len(val) > 0 {
									formsBuf = append(formsBuf, '=')
									formsBuf = appendOneLineHTMLBytes(formsBuf, val, 60)
								}
							}
							formsBuf = append(formsBuf, ')')
						}
					}
				case "meta":
					nm, ok := getAttrBytes(attrSlice, "name", &attrTmp)
					if !ok {
						return "", "", false
					}
					if len(nm) == 0 {
						nm, ok = getAttrBytes(attrSlice, "property", &attrTmp)
						if !ok {
							return "", "", false
						}
					}
					if len(nm) > 0 {
						// Copy nm before overwriting attrTmp with content!
						nmLen := len(nm)
						metasBuf = append(metasBuf, '-', ' ')
						metasBuf = append(metasBuf, nm...)
						ct, ok := getAttrBytes(attrSlice, "content", &attrTmp)
						if !ok {
							return "", "", false
						}
						if len(ct) > 0 {
							metasBuf = append(metasBuf, '=')
							metasBuf = appendOneLineHTMLBytes(metasBuf, ct, 120)
							metasBuf = append(metasBuf, '\n')
						} else {
							metasBuf = metasBuf[:len(metasBuf)-2-nmLen]
						}
					}
				case "a", "link":
					href, ok := getAttrBytes(attrSlice, "href", &attrTmp)
					if !ok {
						return "", "", false
					}
					if len(href) > 0 {
						if _, dup := seenLink[string(href)]; !dup {
							seenLink[string(href)] = struct{}{}
							uniqueLinks++
							if uniqueLinks <= 100 {
								linksBuf = append(linksBuf, '-', ' ')
								linksBuf = append(linksBuf, href...)
								linksBuf = append(linksBuf, '\n')
							}
						}
					}
				}
			} else if string(tag) == "form" {
				if !inForm {
					return "", "", false
				}
				formsBuf = append(formsBuf, '\n')
				inForm = false
			}
		}

		if skipDepth > 0 {
			continue
		}

		if inPre {
			if isClose && string(tag) == "pre" {
				inPre = false
				trimmed := bytes.TrimSpace(preBuf)
				mdRaw = append(mdRaw, "\n\n```\n"...)
				mdRaw = append(mdRaw, trimmed...)
				mdRaw = append(mdRaw, "\n```\n\n"...)
				preBuf = preBuf[:0]
			} else if !isClose && string(tag) == "pre" {
				return "", "", false
			}
			continue
		}

		if inAnchor && string(tag) != "a" {
			if isBlockHTMLTag(tag) {
				return "", "", false
			}
			switch string(tag) {
			case "img":
				if !isClose {
					srcAttr, ok := getAttrBytes(attrSlice, "src", &attrTmp)
					if !ok {
						return "", "", false
					}
					if len(srcAttr) > 0 {
						anchorBuf = append(anchorBuf, '!', '[')
						altAttr, ok := getAttrBytes(attrSlice, "alt", &attrTmp2)
						if !ok {
							return "", "", false
						}
						anchorBuf = append(anchorBuf, altAttr...)
						anchorBuf = append(anchorBuf, ']', '(')
						anchorBuf = append(anchorBuf, srcAttr...)
						anchorBuf = append(anchorBuf, ')')
					}
				}
			case "br":
				if !isClose {
					anchorBuf = append(anchorBuf, '\n')
				}
			case "strong", "b":
				anchorBuf = append(anchorBuf, '*', '*')
			case "em", "i":
				anchorBuf = append(anchorBuf, '*')
			case "code":
				anchorBuf = append(anchorBuf, '`')
			}
			continue
		}

		if !isClose {
			switch string(tag) {
			case "h1", "h2", "h3", "h4", "h5", "h6":
				mdRaw = append(mdRaw, headingPrefixes[tag[1]-'0']...)
			case "title":
				mdRaw = append(mdRaw, "\n\n# "...)
			case "p", "div", "section", "article", "header", "footer", "main", "ul", "ol", "table", "tr", "blockquote":
				mdRaw = append(mdRaw, '\n', '\n')
			case "br":
				mdRaw = append(mdRaw, '\n')
			case "hr":
				mdRaw = append(mdRaw, "\n\n---\n\n"...)
			case "li":
				mdRaw = append(mdRaw, "\n- "...)
			case "strong", "b":
				mdRaw = append(mdRaw, '*', '*')
			case "em", "i":
				mdRaw = append(mdRaw, '*')
			case "code":
				mdRaw = append(mdRaw, '`')
			case "pre":
				inPre = true
				preBuf = preBuf[:0]
			case "a":
				if inAnchor || selfClose {
					return "", "", false
				}
				href, ok := getAttrBytes(attrSlice, "href", &attrTmp)
				if !ok {
					return "", "", false
				}
				inAnchor = true
				anchorBuf = anchorBuf[:0]
				anchorHref = append(anchorHref[:0], href...)
			case "img":
				srcAttr, ok := getAttrBytes(attrSlice, "src", &attrTmp)
				if !ok {
					return "", "", false
				}
				if len(srcAttr) > 0 {
					altAttr, ok := getAttrBytes(attrSlice, "alt", &attrTmp2)
					if !ok {
						return "", "", false
					}
					mdRaw = append(mdRaw, '!', '[')
					mdRaw = append(mdRaw, altAttr...)
					mdRaw = append(mdRaw, ']', '(')
					mdRaw = append(mdRaw, srcAttr...)
					mdRaw = append(mdRaw, ')')
				}
			}
		} else {
			switch string(tag) {
			case "h1", "h2", "h3", "h4", "h5", "h6", "title", "p", "div", "section", "article", "header", "footer", "main", "ul", "ol", "table", "tr", "blockquote":
				mdRaw = append(mdRaw, '\n', '\n')
			case "strong", "b":
				mdRaw = append(mdRaw, '*', '*')
			case "em", "i":
				mdRaw = append(mdRaw, '*')
			case "code":
				mdRaw = append(mdRaw, '`')
			case "a":
				if !inAnchor {
					return "", "", false
				}
				inAnchor = false
				trimmed := bytes.TrimSpace(anchorBuf)
				if len(anchorHref) > 0 && len(trimmed) > 0 {
					mdRaw = append(mdRaw, '[')
					mdRaw = append(mdRaw, trimmed...)
					mdRaw = append(mdRaw, ']', '(')
					mdRaw = append(mdRaw, anchorHref...)
					mdRaw = append(mdRaw, ')')
				} else {
					mdRaw = append(mdRaw, trimmed...)
				}
				anchorBuf = anchorBuf[:0]
				anchorHref = anchorHref[:0]
			}
		}
	}

	if inAnchor || inPre || inForm || inTitle || inTextarea || skipDepth != 0 || openLen != 0 {
		return "", "", false
	}

	out := collapseMarkdownWS(mdRaw)
	if len(out) > 0 && (out[0] <= ' ' || out[0] >= utf8.RuneSelf || out[len(out)-1] <= ' ' || out[len(out)-1] >= utf8.RuneSelf) {
		out = bytes.TrimSpace(out)
	}
	mdOut = string(out)

	if !withRecon {
		return mdOut, "", true
	}
	if uniqueLinks > 100 {
		linksBuf = fmt.Appendf(linksBuf, "- … (%d more)\n", uniqueLinks-100)
	}
	reconOut = assembleReconBytes(commentsBuf, scriptsBuf, endpointsBuf, formsBuf, metasBuf, linksBuf)
	return mdOut, reconOut, true
}

func appendUpperASCIIBytes(b, s []byte) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf {
			return append(b, strings.ToUpper(string(s[i:]))...)
		}
		if 'a' <= c && c <= 'z' {
			c -= 'a' - 'A'
		}
		b = append(b, c)
	}
	return b
}

func assembleReconBytes(comments, scripts, endpoints, forms, metas, links []byte) string {
	total := len(comments) + len(scripts) + len(endpoints) + len(forms) + len(metas) + len(links)
	if total == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len("=== RECON ===") + total + 128)
	b.WriteString("=== RECON ===")
	sections := [...]struct {
		title string
		body  []byte
	}{
		{"COMMENTS", comments},
		{"SCRIPTS (src)", scripts},
		{"INLINE ENDPOINTS", endpoints},
		{"FORMS", forms},
		{"META", metas},
		{"LINKS", links},
	}
	for _, sec := range sections {
		if len(sec.body) == 0 {
			continue
		}
		b.WriteString("\n\n## ")
		b.WriteString(sec.title)
		b.WriteByte('\n')
		b.Write(sec.body)
	}
	return b.String()
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

func isAllHTMLWS(b []byte) bool {
	for _, c := range b {
		if !isHTMLSpace(c) {
			return false
		}
	}
	return true
}

func isVoidHTMLTag(tag []byte) bool {
	switch string(tag) {
	case "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr":
		return true
	}
	return false
}

func isTableStructureTag(tag []byte) bool {
	switch string(tag) {
	case "table", "thead", "tbody", "tfoot", "tr", "td", "th", "caption", "colgroup", "col":
		return true
	}
	return false
}

func isBlockHTMLTag(tag []byte) bool {
	switch string(tag) {
	case "h1", "h2", "h3", "h4", "h5", "h6", "title", "p", "div", "section", "article", "header", "footer", "main", "ul", "ol", "li", "table", "tr", "td", "th", "blockquote", "pre", "hr", "form":
		return true
	}
	return false
}

func normalizeCRTemp(b []byte) []byte {
	if bytes.IndexByte(b, '\r') < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == '\r' {
			out = append(out, '\n')
			if i+1 < len(b) && b[i+1] == '\n' {
				i++
			}
			continue
		}
		out = append(out, b[i])
	}
	return out
}

func appendDecodedText(dst, src []byte, nlToSpace bool) ([]byte, bool) {
	return appendDecodedBytes(dst, src, nlToSpace, false)
}

func appendDecodedBytes(dst, src []byte, nlToSpace, inAttr bool) ([]byte, bool) {
	if bytes.IndexByte(src, '\r') >= 0 {
		src = normalizeCRTemp(src)
	}
	hasAmp := bytes.IndexByte(src, '&') >= 0
	if !hasAmp {
		if !nlToSpace {
			return append(dst, src...), true
		}
		for {
			rel := bytes.IndexByte(src, '\n')
			if rel < 0 {
				return append(dst, src...), true
			}
			dst = append(dst, src[:rel]...)
			dst = append(dst, ' ')
			src = src[rel+1:]
		}
	}
	i := 0
	for i < len(src) {
		c := src[i]
		if c == '\n' && nlToSpace {
			dst = append(dst, ' ')
			i++
			continue
		}
		if c == '&' {
			if dec, n, ok := tryFastEntity(src[i:]); ok {
				dst = append(dst, dec...)
				i += n
				continue
			}
			semi := bytes.IndexByte(src[i+1:], ';')
			if semi > 0 && semi <= 12 && isStrictEntityBody(src[i+1:i+1+semi]) {
				orig := string(src[i : i+semi+2])
				unescaped := html.UnescapeString(orig)
				if inAttr && unescaped != orig && (src[i+1] != '#' && strings.Contains(unescaped, ";")) {
					return dst, false
				}
				if nlToSpace {
					unescaped = strings.ReplaceAll(unescaped, "\n", " ")
				}
				dst = append(dst, unescaped...)
				i += semi + 2
				continue
			}
			if i+1 >= len(src) || isHTMLSpace(src[i+1]) || src[i+1] == '&' {
				dst = append(dst, '&')
				i++
				continue
			}
			if inAttr && i+2 < len(src) && isASCIIAlpha(src[i+1]) && src[i+2] == '=' {
				dst = append(dst, '&')
				i++
				continue
			}
			return dst, false
		}
		dst = append(dst, c)
		i++
	}
	return dst, true
}

func isStrictEntityBody(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	if body[0] == '#' {
		if len(body) >= 3 && (body[1] == 'x' || body[1] == 'X') {
			for _, b := range body[2:] {
				if !(('0' <= b && b <= '9') || ('a' <= b && b <= 'f') || ('A' <= b && b <= 'F')) {
					return false
				}
			}
			return true
		}
		if len(body) < 2 {
			return false
		}
		for _, b := range body[1:] {
			if !('0' <= b && b <= '9') {
				return false
			}
		}
		return true
	}
	if !isASCIIAlpha(body[0]) {
		return false
	}
	for _, b := range body[1:] {
		if !isASCIIAlpha(b) && !('0' <= b && b <= '9') {
			return false
		}
	}
	return true
}

func tryFastEntity(s []byte) (string, int, bool) {
	switch {
	case len(s) >= 5 && s[1] == 'a' && s[2] == 'm' && s[3] == 'p' && s[4] == ';':
		return "&", 5, true
	case len(s) >= 4 && s[1] == 'l' && s[2] == 't' && s[3] == ';':
		return "<", 4, true
	case len(s) >= 4 && s[1] == 'g' && s[2] == 't' && s[3] == ';':
		return ">", 4, true
	case len(s) >= 6 && bytes.HasPrefix(s, []byte("&quot;")):
		return `"`, 6, true
	case len(s) >= 5 && bytes.HasPrefix(s, []byte("&#39;")):
		return `'`, 5, true
	case len(s) >= 6 && bytes.HasPrefix(s, []byte("&apos;")):
		return `'`, 6, true
	case len(s) >= 6 && bytes.HasPrefix(s, []byte("&nbsp;")):
		return "\u00a0", 6, true
	default:
		return "", 0, false
	}
}

func findTagEnd(src []byte, i int) (int, bool) {
	const (
		stWSOrSlash = iota
		stInName
		stAfterName
		stAfterEq
		stUnquoted
		stAfterQuote
		stAfterSlash
	)
	var q byte
	state := stWSOrSlash
	n := len(src)
	for i < n {
		c := src[i]
		if q != 0 {
			if c == q {
				q = 0
				state = stAfterQuote
			}
			i++
			continue
		}
		if c == '>' {
			if state == stAfterEq {
				return 0, false
			}
			return i, true
		}
		if c == '<' {
			return 0, false
		}
		switch state {
		case stAfterQuote:
			if isHTMLSpace(c) {
				state = stWSOrSlash
			} else if c == '/' {
				if i+1 >= n || src[i+1] != '>' {
					return 0, false
				}
				state = stAfterSlash
			} else {
				return 0, false
			}
		case stAfterSlash:
			// Only '>' (already handled above) is allowed after trailing '/'.
			return 0, false
		case stWSOrSlash:
			if isHTMLSpace(c) {
				// stay
			} else if c == '/' {
				if i+1 >= n || src[i+1] != '>' {
					return 0, false
				}
				state = stAfterSlash
			} else if c == '=' || c == '"' || c == '\'' {
				return 0, false
			} else {
				state = stInName
			}
		case stInName:
			if isHTMLSpace(c) {
				state = stAfterName
			} else if c == '=' {
				state = stAfterEq
			} else if c == '/' {
				if i+1 >= n || src[i+1] != '>' {
					return 0, false
				}
				state = stAfterSlash
			} else if c == '"' || c == '\'' {
				return 0, false
			}
		case stAfterName:
			if isHTMLSpace(c) {
				// stay
			} else if c == '=' {
				state = stAfterEq
			} else if c == '/' {
				if i+1 >= n || src[i+1] != '>' {
					return 0, false
				}
				state = stAfterSlash
			} else if c == '"' || c == '\'' {
				return 0, false
			} else {
				state = stInName
			}
		case stAfterEq:
			if isHTMLSpace(c) {
				// stay
			} else if c == '"' || c == '\'' {
				q = c
			} else if c == '=' || c == '/' {
				return 0, false
			} else {
				state = stUnquoted
			}
		case stUnquoted:
			if isHTMLSpace(c) {
				state = stWSOrSlash
			} else if c == '"' || c == '\'' || c == '=' || c == '/' {
				return 0, false
			}
		}
		i++
	}
	return 0, false
}

// getAttrBytes returns the attribute value slice without heap allocation when no
// CR normalization or HTML entity unescaping is required. If tmp is passed and
// decoding is needed, tmp is overwritten and returned.
func getAttrBytes(attrs []byte, target string, tmp *[]byte) ([]byte, bool) {
	n := len(attrs)
	i := 0
	for i < n {
		for i < n && (isHTMLSpace(attrs[i]) || attrs[i] == '/') {
			i++
		}
		if i >= n {
			break
		}
		ks := i
		for i < n && !isHTMLSpace(attrs[i]) && attrs[i] != '=' && attrs[i] != '/' {
			i++
		}
		ke := i
		for i < n && isHTMLSpace(attrs[i]) {
			i++
		}
		vs, ve := i, i
		if i < n && attrs[i] == '=' {
			i++
			for i < n && isHTMLSpace(attrs[i]) {
				i++
			}
			if i < n && (attrs[i] == '"' || attrs[i] == '\'') {
				q := attrs[i]
				i++
				vs = i
				for i < n && attrs[i] != q {
					i++
				}
				ve = i
				if i < n {
					i++
				}
			} else {
				vs = i
				for i < n && !isHTMLSpace(attrs[i]) {
					i++
				}
				ve = i
			}
		}
		if ke-ks == len(target) && equalASCIICI(attrs[ks:ke], target) {
			raw := attrs[vs:ve]
			if bytes.IndexByte(raw, '\r') < 0 && bytes.IndexByte(raw, '&') < 0 {
				return raw, true
			}
			dec, ok := appendDecodedBytes((*tmp)[:0], raw, false, true)
			if !ok {
				return nil, false
			}
			*tmp = dec
			return *tmp, true
		}
	}
	return nil, true
}

func equalASCIICI(b []byte, lowerTarget string) bool {
	if len(b) != len(lowerTarget) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerTarget[i] {
			return false
		}
	}
	return true
}

func indexASCIICI(hay []byte, start int, lowerPat string) int {
	n := len(hay)
	plen := len(lowerPat)
	if plen == 0 || start+plen > n {
		return -1
	}
	firstLo := lowerPat[0]
	i := start
	for i+plen <= n {
		rel := bytes.IndexByte(hay[i:n-plen+1], firstLo)
		if rel < 0 {
			return -1
		}
		i += rel
		if equalASCIICI(hay[i:i+plen], lowerPat) {
			return i
		}
		i++
	}
	return -1
}

func appendOneLineHTMLBytes(dst, src []byte, maxLen int) []byte {
	start := len(dst)
	inSpace := false
	hasOut := false
	for i := 0; i < len(src); {
		var r rune
		var sz int
		if src[i] < utf8.RuneSelf {
			r, sz = rune(src[i]), 1
		} else {
			r, sz = utf8.DecodeRune(src[i:])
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
				dst = append(dst, src[i:i+rem]...)
			}
			return append(dst, "…"...)
		}
		dst = append(dst, src[i:i+sz]...)
		hasOut = true
		i += sz
	}
	return dst
}
