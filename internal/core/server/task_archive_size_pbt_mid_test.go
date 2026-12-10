package server

import (
	"archive/tar"
	"bytes"
	"fmt"
	"math"
	"math/big"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"testing/quick"
)

// PR #134: archivePacker.admit の上限・負値・int64 オーバーフロー防止の性質。
// - 任意の int64 サイズ列（負・MaxInt64 付近を含む）で、受理合計は常に min(maxBytes, maxArchiveBytes) 以下
// - 負のサイズは常に拒否
// - ちょうど上限までは受理、上限 + 1 はサイズ上限エラー文言で拒否

type pbtAdmitSeqCase struct {
	MaxBytes int64
	Sizes    []int64
}

func pbtPickMaxBytes(r *rand.Rand) int64 {
	choices := []int64{
		0,
		1,
		1024,
		1 << 20,
		maxArchivePackBytes,
		maxArchiveBytes,
		maxArchiveBytes + 1,
		math.MaxInt64,
	}
	if r.Intn(3) == 0 {
		return r.Int63n(1<<32) + 1
	}
	return choices[r.Intn(len(choices))]
}

func (pbtAdmitSeqCase) Generate(r *rand.Rand, _ int) reflect.Value {
	maxBytes := pbtPickMaxBytes(r)
	limit := min(maxBytes, maxArchiveBytes)
	n := 1 + r.Intn(24)
	sizes := make([]int64, n)
	for i := range sizes {
		switch r.Intn(9) {
		case 0:
			sizes[i] = 0
		case 1:
			sizes[i] = 1
		case 2:
			// Negative values including MinInt64
			negs := []int64{-1, -2, -4096, math.MinInt64}
			sizes[i] = negs[r.Intn(len(negs))]
		case 3:
			// Values near MaxInt64 to trigger int64 sum wrap-around
			huge := []int64{math.MaxInt64, math.MaxInt64 - 1, math.MaxInt64 - 1024, math.MaxInt64 / 2}
			sizes[i] = huge[r.Intn(len(huge))]
		case 4:
			if limit > 0 {
				sizes[i] = r.Int63n(limit/4 + 1)
			}
		case 5:
			sizes[i] = limit
		case 6:
			if limit < math.MaxInt64 {
				sizes[i] = limit + 1
			} else {
				sizes[i] = math.MaxInt64
			}
		case 7:
			sizes[i] = maxArchivePackBytes + int64(r.Intn(3)-1)
		default:
			sizes[i] = r.Int63()
		}
	}
	return reflect.ValueOf(pbtAdmitSeqCase{
		MaxBytes: maxBytes,
		Sizes:    sizes,
	})
}

func pbtIsSizeLimitErr(err error, limit int64) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	wantLimit := fmt.Sprintf("上限（%g GiB）", float64(limit)/(1<<30))
	return strings.Contains(msg, wantLimit) &&
		!strings.Contains(msg, "extraction safety limits") &&
		!strings.Contains(msg, "path too long")
}

func TestArchivePackerAdmitSequencePropertiesPBT(t *testing.T) {
	if maxArchivePackBytes <= 0 || maxArchivePackBytes > maxArchiveBytes {
		t.Fatalf("maxArchivePackBytes=%d must satisfy 0 < maxArchivePackBytes <= maxArchiveBytes(%d)",
			maxArchivePackBytes, maxArchiveBytes)
	}

	cfg := &quick.Config{
		MaxCount: 250,
		Rand:     rand.New(rand.NewSource(13401)),
	}
	prop := func(tc pbtAdmitSeqCase) bool {
		p := &archivePacker{
			tw:       tar.NewWriter(&bytes.Buffer{}),
			maxName:  4096,
			maxBytes: tc.MaxBytes,
		}
		limit := min(tc.MaxBytes, maxArchiveBytes)
		bigLimit := big.NewInt(limit)
		bigTotal := big.NewInt(0)

		for i, s := range tc.Sizes {
			name := fmt.Sprintf("files/tasks/1/item_%d", i)
			err := p.admit(name, s)
			if s < 0 {
				if err == nil {
					t.Errorf("maxBytes=%d step=%d: negative size %d was admitted", tc.MaxBytes, i, s)
					return false
				}
				continue
			}
			cand := new(big.Int).Add(bigTotal, big.NewInt(s))
			if cand.Cmp(bigLimit) > 0 {
				if !pbtIsSizeLimitErr(err, limit) {
					t.Errorf("maxBytes=%d limit=%d used=%d step=%d size=%d: want size-limit error, got %v",
						tc.MaxBytes, limit, p.size, i, s, err)
					return false
				}
				continue
			}
			if err != nil {
				t.Errorf("maxBytes=%d limit=%d used=%d step=%d size=%d: valid size rejected: %v",
					tc.MaxBytes, limit, p.size, i, s, err)
				return false
			}
			// Mirror addFile accounting for admitted entries.
			p.size += s
			bigTotal = cand
			if p.size < 0 || p.size > limit || big.NewInt(p.size).Cmp(bigTotal) != 0 {
				t.Errorf("admitted total invariant broken: p.size=%d bigTotal=%s limit=%d", p.size, bigTotal, limit)
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

type pbtBoundaryCase struct {
	MaxBytes int64
	Used     int64
}

func (pbtBoundaryCase) Generate(r *rand.Rand, _ int) reflect.Value {
	maxBytes := pbtPickMaxBytes(r)
	limit := min(maxBytes, maxArchiveBytes)
	var used int64
	if limit > 0 {
		switch r.Intn(4) {
		case 0:
			used = 0
		case 1:
			used = limit
		case 2:
			used = 1
		default:
			used = r.Int63n(limit + 1)
		}
	}
	return reflect.ValueOf(pbtBoundaryCase{MaxBytes: maxBytes, Used: used})
}

func TestArchivePackerExactBoundaryPBT(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 250,
		Rand:     rand.New(rand.NewSource(13402)),
	}
	prop := func(tc pbtBoundaryCase) bool {
		limit := min(tc.MaxBytes, maxArchiveBytes)
		rem := limit - tc.Used

		// Exact boundary (used + rem == limit) MUST be admitted.
		pExact := &archivePacker{
			tw:       tar.NewWriter(&bytes.Buffer{}),
			maxName:  4096,
			maxBytes: tc.MaxBytes,
			size:     tc.Used,
		}
		if err := pExact.admit("files/tasks/1/exact", rem); err != nil {
			t.Errorf("exact boundary rejected (maxBytes=%d limit=%d used=%d rem=%d): %v",
				tc.MaxBytes, limit, tc.Used, rem, err)
			return false
		}

		// Boundary + 1 MUST be rejected specifically with the size-limit error.
		if rem < math.MaxInt64 {
			pOver := &archivePacker{
				tw:       tar.NewWriter(&bytes.Buffer{}),
				maxName:  4096,
				maxBytes: tc.MaxBytes,
				size:     tc.Used,
			}
			err := pOver.admit("files/tasks/1/over", rem+1)
			if !pbtIsSizeLimitErr(err, limit) {
				t.Errorf("boundary+1 did not yield size-limit error (maxBytes=%d limit=%d used=%d size=%d): %v",
					tc.MaxBytes, limit, tc.Used, rem+1, err)
				return false
			}
		}

		// Overflow candidate when used >= 1 and size = MaxInt64 MUST be rejected with size-limit error.
		if tc.Used >= 1 {
			pOverflow := &archivePacker{
				tw:       tar.NewWriter(&bytes.Buffer{}),
				maxName:  4096,
				maxBytes: tc.MaxBytes,
				size:     tc.Used,
			}
			err := pOverflow.admit("files/tasks/1/overflow", math.MaxInt64)
			if !pbtIsSizeLimitErr(err, limit) {
				t.Errorf("overflow candidate did not yield size-limit error (maxBytes=%d limit=%d used=%d): %v",
					tc.MaxBytes, limit, tc.Used, err)
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
