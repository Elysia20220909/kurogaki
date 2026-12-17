package intercept

import (
	"bytes"
	"encoding/binary"
	"sync"
	"unicode/utf8"
	"unsafe"
)

const maxFastJSONDepth = 32

var formBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 4096)
		return &b
	},
}

func getPooledBuf(minCap int) *[]byte {
	bp := formBufPool.Get().(*[]byte)
	if cap(*bp) < minCap {
		*bp = make([]byte, 0, minCap)
	} else {
		*bp = (*bp)[:0]
	}
	return bp
}

func putPooledBuf(bp *[]byte) {
	if bp == nil {
		return
	}
	if cap(*bp) <= 256*1024 {
		*bp = (*bp)[:0]
		formBufPool.Put(bp)
	}
}

type fastJSONContainer struct {
	isObj   bool
	needSep bool // before next item/member
	hasPrev bool
	prevOff uint32
	prevEnd uint32
}

// parseCanonicalGoJSON checks whether src is a compact canonical Go JSON encoding
// with strictly sorted unique object keys, valid UTF-8 strings, and no ambiguous
// escapes or formatting.
//
// When escapeHTML is false (digestInput / json.Marshal), raw '<', '>', '&' are
// rejected (since json.Marshal escapes them) and numbers allow arbitrary RFC 8259
// syntax (matching json.Decoder.UseNumber + json.Marshal).
//
// When escapeHTML is true (inputForms / Encoder.SetEscapeHTML(false)), raw '<', '>',
// '&' are allowed, canonical '\u003c', '\u003e', '\u0026' set hadHTML=true, and
// numbers are restricted to short integers exact in float64.
//
// If onValue is non-nil, it is invoked once for each string value with its unquoted
// raw slice and whether any '\' escape was seen inside it.
func parseCanonicalGoJSON(src []byte, preserveNumber bool, escapeHTMLValue bool, onValue func(body []byte, escaped bool)) (hadHTML bool, ok bool) {
	n := len(src)
	if n == 0 {
		return false, false
	}

	var stack [maxFastJSONDepth]fastJSONContainer
	depth := 0
	p := 0
	expectValue := true
	expectKey := false

	for {
		if expectValue {
			if p >= n {
				return false, false
			}
			switch src[p] {
			case '{':
				if depth >= maxFastJSONDepth {
					return false, false
				}
				p++
				if p < n && src[p] == '}' {
					p++
					expectValue = false
					expectKey = false
				} else {
					stack[depth] = fastJSONContainer{isObj: true}
					depth++
					expectValue = false
					expectKey = true
					continue
				}
			case '[':
				if depth >= maxFastJSONDepth {
					return false, false
				}
				p++
				if p < n && src[p] == ']' {
					p++
					expectValue = false
				} else {
					stack[depth] = fastJSONContainer{isObj: false}
					depth++
					expectValue = true
					continue
				}
			case '"':
				bodyStart, bodyEnd, escaped, itemHTML, nextP, strOK := scanGoJSONString(src, p, !escapeHTMLValue)
				if !strOK {
					return false, false
				}
				if itemHTML {
					hadHTML = true
				}
				p = nextP
				if onValue != nil {
					onValue(src[bodyStart:bodyEnd], escaped)
				}
				expectValue = false
			case 't':
				if p+4 > n || src[p+1] != 'r' || src[p+2] != 'u' || src[p+3] != 'e' {
					return false, false
				}
				p += 4
				expectValue = false
			case 'f':
				if p+5 > n || src[p+1] != 'a' || src[p+2] != 'l' || src[p+3] != 's' || src[p+4] != 'e' {
					return false, false
				}
				p += 5
				expectValue = false
			case 'n':
				if p+4 > n || src[p+1] != 'u' || src[p+2] != 'l' || src[p+3] != 'l' {
					return false, false
				}
				p += 4
				expectValue = false
			default:
				nextP, numOK := scanJSONNumber(src, p, preserveNumber)
				if !numOK {
					return false, false
				}
				p = nextP
				expectValue = false
			}
		} else if expectKey {
			if p >= n || src[p] != '"' {
				return false, false
			}
			bodyStart, bodyEnd, escaped, _, nextP, strOK := scanGoJSONString(src, p, !escapeHTMLValue)
			if !strOK || escaped {
				return false, false
			}
			p = nextP
			top := &stack[depth-1]
			curKey := src[bodyStart:bodyEnd]
			if top.hasPrev && bytes.Compare(src[top.prevOff:top.prevEnd], curKey) >= 0 {
				return false, false
			}
			top.hasPrev = true
			top.prevOff = uint32(bodyStart)
			top.prevEnd = uint32(bodyEnd)
			if p >= n || src[p] != ':' {
				return false, false
			}
			p++
			expectKey = false
			expectValue = true
			continue
		}

		// Close containers or advance comma cleanly while !expectValue && !expectKey.
		for !expectValue && !expectKey {
			if depth == 0 {
				return hadHTML, p == n
			}
			if p >= n {
				return false, false
			}
			top := &stack[depth-1]
			if top.isObj {
				if src[p] == '}' {
					p++
					depth--
					continue
				}
				if src[p] != ',' {
					return false, false
				}
				p++
				expectKey = true
			} else {
				if src[p] == ']' {
					p++
					depth--
					continue
				}
				if src[p] != ',' {
					return false, false
				}
				p++
				expectValue = true
			}
		}
	}
}

func hasZeroByteSWAR(x uint64) uint64 {
	return (x - 0x0101010101010101) & ^x & 0x8080808080808080
}

func scanGoJSONString(src []byte, quoteStart int, escapeHTML bool) (bodyStart, bodyEnd int, escaped, hadHTML bool, nextP int, ok bool) {
	n := len(src)
	p := quoteStart + 1
	bodyStart = p
	for p < n {
		if !escapeHTML {
			for p+8 <= n {
				w := binary.LittleEndian.Uint64(src[p:])
				if (w&0x8080808080808080) != 0 ||
					((w-0x2020202020202020)&0x8080808080808080) != 0 ||
					hasZeroByteSWAR(w^0x2222222222222222) != 0 ||
					hasZeroByteSWAR(w^0x5c5c5c5c5c5c5c5c) != 0 {
					break
				}
				p += 8
			}
		} else {
			for p+8 <= n {
				w := binary.LittleEndian.Uint64(src[p:])
				if (w&0x8080808080808080) != 0 ||
					((w-0x2020202020202020)&0x8080808080808080) != 0 ||
					hasZeroByteSWAR(w^0x2222222222222222) != 0 ||
					hasZeroByteSWAR(w^0x5c5c5c5c5c5c5c5c) != 0 ||
					hasZeroByteSWAR(w^0x3c3c3c3c3c3c3c3c) != 0 ||
					hasZeroByteSWAR(w^0x3e3e3e3e3e3e3e3e) != 0 ||
					hasZeroByteSWAR(w^0x2626262626262626) != 0 {
					break
				}
				p += 8
			}
		}
		if p >= n {
			break
		}
		c := src[p]
		if c == '"' {
			return bodyStart, p, escaped, hadHTML, p + 1, true
		}
		if c < 0x20 {
			return 0, 0, false, false, 0, false
		}
		if escapeHTML && (c == '<' || c == '>' || c == '&') {
			return 0, 0, false, false, 0, false
		}
		if c == '\\' {
			escaped = true
			if p+1 >= n {
				return 0, 0, false, false, 0, false
			}
			switch src[p+1] {
			case '"', '\\', 'n', 'r', 't':
				p += 2
				continue
			case 'u':
				if p+6 > n {
					return 0, 0, false, false, 0, false
				}
				hex := src[p+2 : p+6]
				if hex[0] == '0' && hex[1] == '0' &&
					((hex[2] == '3' && (hex[3] == 'c' || hex[3] == 'e')) ||
						(hex[2] == '2' && hex[3] == '6')) {
					hadHTML = true
					p += 6
					continue
				}
				return 0, 0, false, false, 0, false
			default:
				return 0, 0, false, false, 0, false
			}
		}
		if c < utf8.RuneSelf {
			p++
			continue
		}
		r, sz := utf8.DecodeRune(src[p:])
		if (r == utf8.RuneError && sz == 1) || r == '\u2028' || r == '\u2029' {
			return 0, 0, false, false, 0, false
		}
		p += sz
	}
	return 0, 0, false, false, 0, false
}

func scanJSONNumber(src []byte, start int, preserveNumber bool) (int, bool) {
	n := len(src)
	p := start
	if p >= n {
		return 0, false
	}
	neg := false
	if src[p] == '-' {
		neg = true
		p++
		if p >= n {
			return 0, false
		}
	}
	if src[p] == '0' {
		if !preserveNumber && neg {
			return 0, false
		}
		p++
		if p < n && '0' <= src[p] && src[p] <= '9' {
			return 0, false
		}
	} else if '1' <= src[p] && src[p] <= '9' {
		digits := 0
		for p < n && '0' <= src[p] && src[p] <= '9' {
			p++
			digits++
		}
		if !preserveNumber && digits > 15 {
			return 0, false
		}
	} else {
		return 0, false
	}

	if p < n && src[p] == '.' {
		if !preserveNumber {
			return 0, false
		}
		p++
		if p >= n || !('0' <= src[p] && src[p] <= '9') {
			return 0, false
		}
		for p < n && '0' <= src[p] && src[p] <= '9' {
			p++
		}
	}
	if p < n && (src[p] == 'e' || src[p] == 'E') {
		if !preserveNumber {
			return 0, false
		}
		p++
		if p < n && (src[p] == '+' || src[p] == '-') {
			p++
		}
		if p >= n || !('0' <= src[p] && src[p] <= '9') {
			return 0, false
		}
		for p < n && '0' <= src[p] && src[p] <= '9' {
			p++
		}
	}
	return p, true
}

func appendUnescapedGoJSON(dst, body []byte, unescapeHTML bool) []byte {
	for len(body) > 0 {
		rel := bytes.IndexByte(body, '\\')
		if rel < 0 {
			return append(dst, body...)
		}
		dst = append(dst, body[:rel]...)
		body = body[rel:]
		switch body[1] {
		case '"':
			dst = append(dst, '"')
			body = body[2:]
		case '\\':
			dst = append(dst, '\\')
			body = body[2:]
		case 'n':
			dst = append(dst, '\n')
			body = body[2:]
		case 'r':
			dst = append(dst, '\r')
			body = body[2:]
		case 't':
			dst = append(dst, '\t')
			body = body[2:]
		case 'u':
			if unescapeHTML && len(body) >= 6 && body[2] == '0' && body[3] == '0' {
				if body[4] == '3' && body[5] == 'c' {
					dst = append(dst, '<')
					body = body[6:]
					continue
				}
				if body[4] == '3' && body[5] == 'e' {
					dst = append(dst, '>')
					body = body[6:]
					continue
				}
				if body[4] == '2' && body[5] == '6' {
					dst = append(dst, '&')
					body = body[6:]
					continue
				}
			}
			dst = append(dst, body[:2]...)
			body = body[2:]
		}
	}
	return dst
}

// appendJSONWithoutHTMLEscapes copies validated canonical JSON input while converting
// only JSON string escape sequences \u003c / \u003e / \u0026 into '<' / '>' / '&'.
func appendJSONWithoutHTMLEscapes(dst, src []byte) []byte {
	inStr := false
	i := 0
	n := len(src)
	lastCopy := 0
	for i < n {
		c := src[i]
		if !inStr {
			if c == '"' {
				inStr = true
			}
			i++
			continue
		}
		if c == '"' {
			inStr = false
			i++
			continue
		}
		if c == '\\' {
			if i+1 < n && src[i+1] == 'u' && i+6 <= n && src[i+2] == '0' && src[i+3] == '0' {
				var rep byte
				switch {
				case src[i+4] == '3' && src[i+5] == 'c':
					rep = '<'
				case src[i+4] == '3' && src[i+5] == 'e':
					rep = '>'
				case src[i+4] == '2' && src[i+5] == '6':
					rep = '&'
				}
				if rep != 0 {
					dst = append(dst, src[lastCopy:i]...)
					dst = append(dst, rep)
					i += 6
					lastCopy = i
					continue
				}
			}
			i += 2
			continue
		}
		i++
	}
	return append(dst, src[lastCopy:]...)
}

// inputFormsMatch builds input forms backed by pooled scratch buffers whose lifetime is
// scoped strictly to Match() via returned cleanup slice. On non-canonical JSON it falls
// back transparently to inputForms.
func inputFormsMatch(input []byte) (forms []string, pooled []*[]byte) {
	if len(input) == 0 {
		return []string{""}, nil
	}
	raw := unsafe.String(unsafe.SliceData(input), len(input))

	type valSpan struct {
		start   int
		end     int
		escaped bool
	}
	var stackSpans [16]valSpan
	spans := stackSpans[:0]
	needBufLen := 0
	inputPtr := uintptr(unsafe.Pointer(unsafe.SliceData(input)))

	hadHTML, ok := parseCanonicalGoJSON(input, false, true, func(body []byte, escaped bool) {
		var off int
		if len(body) > 0 {
			off = int(uintptr(unsafe.Pointer(unsafe.SliceData(body))) - inputPtr)
		}
		if len(body) == len(input) && !escaped {
			return
		}
		spans = append(spans, valSpan{start: off, end: off + len(body), escaped: escaped})
		if escaped {
			needBufLen += len(body)
		}
	})
	if !ok {
		return inputForms(input), nil
	}

	if hadHTML {
		needBufLen += len(input)
	}

	extra := len(spans)
	if hadHTML {
		extra++
	}
	forms = make([]string, 1, 1+extra)
	forms[0] = raw

	var bp *[]byte
	if needBufLen > 0 {
		// Pre-sizing >= needBufLen guarantees *bp never reallocates across appends.
		bp = getPooledBuf(needBufLen)
		pooled = append(pooled, bp)
	}

	if hadHTML {
		normStart := len(*bp)
		*bp = appendJSONWithoutHTMLEscapes(*bp, input)
		normSlice := (*bp)[normStart:]
		if !bytes.Equal(normSlice, input) {
			forms = append(forms, unsafe.String(unsafe.SliceData(normSlice), len(normSlice)))
		}
	}

	for _, sp := range spans {
		body := input[sp.start:sp.end]
		if !sp.escaped {
			forms = append(forms, unsafe.String(unsafe.SliceData(body), len(body)))
			continue
		}
		valStart := len(*bp)
		*bp = appendUnescapedGoJSON(*bp, body, true)
		valSlice := (*bp)[valStart:]
		if !bytes.Equal(valSlice, input) {
			forms = append(forms, unsafe.String(unsafe.SliceData(valSlice), len(valSlice)))
		}
	}
	return forms, pooled
}
