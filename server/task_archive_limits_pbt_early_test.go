package server

import (
	"archive/tar"
	"bytes"
	"fmt"
	"math"
	"math/rand"
	"path/filepath"
	"strings"
	"testing"
	"testing/quick"
)

// PR #90 (HEAD unit property for archivePacker bounds: entry count, listed walk
// count, byte ceiling with int64 overflow safety, and path length vs archiveNameLimit).

func TestArchivePackerBoundsProperty(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 300,
		Rand:     rand.New(rand.NewSource(9002)),
	}

	// 1. Path length bound: archiveNameLimit matches PATH_MAX-1 minus restore dir;
	//    names <= limit pass, names > limit are refused before writing.
	propPathLen := func(dirDepth uint8, delta int8) bool {
		segs := []string{"app", "data", "archives", "tasks"}
		for i := range int(dirDepth % 5) {
			segs = append(segs, fmt.Sprintf("sub%d", i))
		}
		segs = append(segs, "task-42-7.tar.zst")
		archivePath := filepath.Join(segs...)
		limit := archiveNameLimit(archivePath)
		if limit <= 0 {
			return false
		}

		nameLen := limit + int(delta)
		if nameLen < 1 {
			nameLen = 1
		}
		p := &archivePacker{tw: tar.NewWriter(&bytes.Buffer{}), maxName: limit, maxBytes: math.MaxInt64}
		err := p.admit(strings.Repeat("a", nameLen), 0)
		wantErr := nameLen > limit
		if (err != nil) != wantErr {
			t.Logf("limit=%d nameLen=%d -> err=%v, wantErr=%v", limit, nameLen, err, wantErr)
			return false
		}
		return true
	}
	if err := quick.Check(propPathLen, cfg); err != nil {
		t.Fatal(err)
	}

	// 2. Entry count and listed-walk ceilings.
	propCounts := func(startCount uint32, addCount uint8) bool {
		// Test around the boundary [maxArchiveFiles-10, maxArchiveFiles+5].
		base := maxArchiveFiles - 10 + int(startCount%16)
		p := &archivePacker{tw: tar.NewWriter(&bytes.Buffer{}), maxName: 512, maxBytes: math.MaxInt64, entries: base, listed: base}
		steps := 1 + int(addCount%12)
		for range steps {
			wantEntryErr := p.entries+1 > maxArchiveFiles
			if err := p.admit("files/a.txt", 0); (err != nil) != wantEntryErr {
				t.Logf("entries=%d -> admit err=%v, wantErr=%v", p.entries, err, wantEntryErr)
				return false
			}
			wantListErr := p.listed+1 > maxArchiveFiles
			if err := p.list(); (err != nil) != wantListErr {
				t.Logf("listed=%d -> list err=%v, wantErr=%v", p.listed, err, wantListErr)
				return false
			}
		}
		return true
	}
	if err := quick.Check(propCounts, cfg); err != nil {
		t.Fatal(err)
	}

	// 3. Size bound (including negative sizes and int64 overflow candidates).
	propBytes := func(seed int64, rawLimit uint32) bool {
		rng := rand.New(rand.NewSource(seed))
		maxBytes := int64(1 + rawLimit%1_000_000)
		p := &archivePacker{tw: tar.NewWriter(&bytes.Buffer{}), maxName: 512, maxBytes: maxBytes}
		var accepted int64

		for range 12 {
			var sz int64
			switch rng.Intn(6) {
			case 0:
				sz = -1 - int64(rng.Intn(1000))
			case 1:
				sz = math.MaxInt64 - int64(rng.Intn(100))
			case 2:
				sz = maxBytes - accepted // exact remaining budget
			case 3:
				sz = maxBytes - accepted + 1 // 1 byte over budget
			default:
				sz = int64(rng.Intn(int(maxBytes/2 + 2)))
			}

			err := p.admit("files/item.bin", sz)
			wantReject := sz < 0 || sz > maxBytes-accepted
			if (err != nil) != wantReject {
				t.Logf("maxBytes=%d accepted=%d sz=%d -> err=%v, wantReject=%v", maxBytes, accepted, sz, err, wantReject)
				return false
			}
			if err == nil {
				p.size += sz
				accepted += sz
			}
			if accepted > maxBytes {
				t.Logf("accepted %d exceeded maxBytes %d", accepted, maxBytes)
				return false
			}
		}
		return true
	}
	if err := quick.Check(propBytes, cfg); err != nil {
		t.Fatal(err)
	}
}
