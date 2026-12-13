package webfetch

// relPathOK mirrors the exact ASCII character class in reEndpoint:
// [A-Za-z0-9._~$&'()*+,;=:@%/?#\[\]-]
var relPathOK = func() [256]bool {
	var t [256]bool
	for c := 'A'; c <= 'Z'; c++ {
		t[c] = true
	}
	for c := 'a'; c <= 'z'; c++ {
		t[c] = true
	}
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	for _, c := range []byte("._~$&'()*+,;=:@%/?#[]-") {
		t[c] = true
	}
	return t
}()

func isEndpointQuote(c byte) bool {
	return c == '"' || c == '\'' || c == '`'
}

// isReSpace matches Go RE2's \s class: [\t\n\f\r ].
func isReSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

// scanEndpointsGo scans src for non-overlapping matches identical to:
//
//	reEndpoint.FindAllSubmatch(src, maxMatches)
//
// writing capture-group-1 byte offsets and lengths into starts/lens without heap allocation.
func scanEndpointsGo(src []byte, maxMatches int, starts, lens []uint32) int {
	limit := maxMatches
	if len(starts) < limit {
		limit = len(starts)
	}
	if len(lens) < limit {
		limit = len(lens)
	}
	n := len(src)
	if limit <= 0 || n < 4 {
		return 0
	}

	found := 0
	i := 0
	for i+3 < n && found < limit {
		// Seek next opening quote (", ', or `).
		qpos := n
		for j := i; j < n; j++ {
			c := src[j]
			if c == '"' || c == '\'' || c == '`' {
				qpos = j
				break
			}
		}
		if qpos+3 >= n {
			break
		}

		p := qpos + 1
		// Branch 1: https?://[^"'`\s]+
		if src[p] == 'h' && p+7 < n && src[p+1] == 't' && src[p+2] == 't' && src[p+3] == 'p' {
			k := p + 4
			if k < n && src[k] == 's' {
				k++
			}
			if k+3 < n && src[k] == ':' && src[k+1] == '/' && src[k+2] == '/' {
				k += 3
				bodyStart := k
				for k < n && !isEndpointQuote(src[k]) && !isReSpace(src[k]) {
					k++
				}
				if k > bodyStart && k < n && isEndpointQuote(src[k]) {
					starts[found] = uint32(p)
					lens[found] = uint32(k - p)
					found++
					i = k + 1
					continue
				}
			}
		}

		// Branch 2: /[A-Za-z0-9._~$&'()*+,;=:@%/?#\[\]-]{2,}
		// Note: '\'' is both in relPathOK and a valid closing quote, so backtrack
		// from the greedy maximum match over '\'' to mirror RE2 semantics exactly.
		if src[p] == '/' {
			k := p + 1
			for k < n && relPathOK[src[k]] {
				k++
			}
			if k < n && isEndpointQuote(src[k]) && k-(p+1) >= 2 {
				starts[found] = uint32(p)
				lens[found] = uint32(k - p)
				found++
				i = k + 1
				continue
			}
			matched := false
			for bk := k; bk > p+3; {
				bk--
				if src[bk] == '\'' {
					starts[found] = uint32(p)
					lens[found] = uint32(bk - p)
					found++
					i = bk + 1
					matched = true
					break
				}
			}
			if matched {
				continue
			}
		}

		i = qpos + 1
	}
	return found
}
