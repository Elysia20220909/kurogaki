//go:build !caccel && !rustaccel

package intercept

import "strings"

func foldASCIIUpperDispatch(s string, dst []byte) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			return false
		}
		if 'a' <= c && c <= 'z' {
			c -= 'a' - 'A'
		}
		dst[i] = c
	}
	return true
}

func containsAnyLiteralDispatch(hay string, grp *packedLiteralGroup) bool {
	for _, lit := range grp.lits {
		if strings.Contains(hay, lit) {
			return true
		}
	}
	return false
}

func evalACBatchDispatch(hay string, isASCII bool, pf *rulesetPrefilter, outWords []uint64) {
	evalACPureGo(hay, isASCII, pf, outWords)
}
