package server

import (
	"archive/tar"
	"bytes"
	"math"
	"math/rand"
	"testing"
	"testing/quick"
)

// PR #134 (pre-existing archivePacker.admit API PBT):
// 負のサイズおよび int64 加算であふれるサイズは、どの初期合計でも必ず拒否される。

func TestArchivePackerAdmitRejectsNegativeAndOverflowPBT(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 200,
		Rand:     rand.New(rand.NewSource(13403)),
	}
	prop := func(rawUsed uint32, rawNeg uint32, rawDelta uint32) bool {
		// 1) Any negative size must always be rejected.
		neg := -int64(rawNeg) - 1
		pNeg := &archivePacker{
			tw:      tar.NewWriter(&bytes.Buffer{}),
			maxName: 4096,
			size:    int64(rawUsed),
		}
		if err := pNeg.admit("files/tasks/1/neg", neg); err == nil {
			t.Errorf("admit accepted negative size %d with used=%d", neg, pNeg.size)
			return false
		}
		if err := (&archivePacker{tw: tar.NewWriter(&bytes.Buffer{}), maxName: 4096}).admit("files/tasks/1/minint64", math.MinInt64); err == nil {
			t.Error("admit accepted math.MinInt64")
			return false
		}

		// 2) Any size that overflows int64 when added to used (>= 1) must always be rejected.
		used := int64(rawUsed) + 1
		// Choose size in [MaxInt64 - used + 1, MaxInt64] so used + size wraps to negative.
		span := used
		offset := int64(rawDelta) % span
		overflowSize := math.MaxInt64 - offset
		pOverflow := &archivePacker{
			tw:      tar.NewWriter(&bytes.Buffer{}),
			maxName: 4096,
			size:    used,
		}
		if err := pOverflow.admit("files/tasks/1/overflow", overflowSize); err == nil {
			t.Errorf("admit accepted int64-overflowing size %d with used=%d (sum wraps to %d)",
				overflowSize, used, used+overflowSize)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
