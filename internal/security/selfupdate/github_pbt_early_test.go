package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"testing"
	"testing/quick"
)

// PR #17: Classify / FetchLatest status-code & network classification property,
// and AssetName -> SHA256SUMS -> parseSums round-trip property.

type pbtRTFunc func(*http.Request) (*http.Response, error)

func (f pbtRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSelfUpdateClassifyAndFetchLatestProperty(t *testing.T) {
	if Repo != "Elysia20220909/liminwall" {
		t.Fatalf("Repo = %q, want Elysia20220909/liminwall", Repo)
	}
	if Classify(nil) != "" {
		t.Fatalf("Classify(nil) = %q, want empty", Classify(nil))
	}

	cfg := &quick.Config{
		MaxCount: 300,
		Rand:     rand.New(rand.NewSource(1701)),
	}
	prop := func(mode uint8, rawCode uint16, errTag uint8) bool {
		ctx := context.Background()
		switch mode % 5 {
		case 0: // Transport / network error
			client := &http.Client{Transport: pbtRTFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() != latestURL {
					return nil, fmt.Errorf("unexpected URL %s", r.URL)
				}
				return nil, fmt.Errorf("dial tcp: simulated error %d", errTag)
			})}
			_, err := FetchLatest(ctx, client)
			if err == nil || Classify(err) != KindNetwork {
				t.Logf("network failure: err=%v classify=%q", err, Classify(err))
				return false
			}
			if !strings.Contains(err.Error(), "プロキシ") {
				t.Logf("network failure missing proxy hint: %q", err.Error())
				return false
			}
			return true

		case 1: // Explicit 404 (no release)
			client := &http.Client{Transport: pbtRTFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader(`{"message":"Not Found"}`)),
					Header:     make(http.Header),
				}, nil
			})}
			_, err := FetchLatest(ctx, client)
			if err == nil || Classify(err) != KindNoRelease {
				t.Logf("404: err=%v classify=%q", err, Classify(err))
				return false
			}
			if strings.Contains(err.Error(), "プロキシ") || strings.Contains(err.Error(), "接続できません") {
				t.Logf("404 must not look like a network/proxy failure: %q", err.Error())
				return false
			}
			return true

		case 2: // Arbitrary HTTP status code in [100, 599]
			code := 100 + int(rawCode%500)
			if code == http.StatusOK {
				code = http.StatusInternalServerError
			}
			client := &http.Client{Transport: pbtRTFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: code,
					Body:       io.NopCloser(strings.NewReader(`{}`)),
					Header:     make(http.Header),
				}, nil
			})}
			_, err := FetchLatest(ctx, client)
			if err == nil {
				t.Logf("status %d unexpectedly succeeded", code)
				return false
			}
			want := KindOther
			if code == http.StatusNotFound {
				want = KindNoRelease
			}
			if got := Classify(err); got != want {
				t.Logf("status %d: Classify=%q, want %q", code, got, want)
				return false
			}
			if strings.Contains(err.Error(), "プロキシ") {
				t.Logf("non-network status %d suggested proxy: %q", code, err.Error())
				return false
			}
			return true

		case 3: // 200 OK with malformed JSON or missing tag_name -> KindOther
			body := "{broken json"
			if errTag%2 == 1 {
				body = `{"tag_name":"   "}`
			}
			client := &http.Client{Transport: pbtRTFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(body)),
					Header:     make(http.Header),
				}, nil
			})}
			_, err := FetchLatest(ctx, client)
			if err == nil || Classify(err) != KindOther {
				t.Logf("bad 200 body %q: err=%v classify=%q", body, err, Classify(err))
				return false
			}
			return true

		default: // Arbitrary unwrapped error -> KindOther
			if got := Classify(fmt.Errorf("plain-%d", errTag)); got != KindOther {
				t.Logf("plain error classified as %q, want %q", got, KindOther)
				return false
			}
			return true
		}
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestSelfUpdateAssetNameParseSumsRoundTripProperty(t *testing.T) {
	oses := []string{"linux", "darwin", "windows", "freebsd"}
	arches := []string{"amd64", "arm64", "386"}

	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(1702)),
	}
	prop := func(major, minor, patch uint16, withV bool, osIdx, archIdx uint8, payload []byte, upperHex, binaryStar bool) bool {
		ver := fmt.Sprintf("%d.%d.%d", major, minor, patch)
		tag := ver
		if withV {
			tag = "v" + ver
		}
		goos := oses[int(osIdx)%len(oses)]
		goarch := arches[int(archIdx)%len(arches)]

		name := AssetName(tag, goos, goarch)
		if strings.HasPrefix(name, "liminwall-v") {
			t.Logf("AssetName(%q, %q, %q) = %q kept leading v", tag, goos, goarch, name)
			return false
		}
		wantName := fmt.Sprintf("liminwall-%s-%s-%s.zip", ver, goos, goarch)
		if name != wantName {
			t.Logf("AssetName(%q, %q, %q) = %q, want %q", tag, goos, goarch, name, wantName)
			return false
		}

		sumBytes := sha256.Sum256(payload)
		digest := hex.EncodeToString(sumBytes[:])
		writtenDigest := digest
		if upperHex {
			writtenDigest = strings.ToUpper(digest)
		}
		sep := "  "
		if binaryStar {
			sep = " *"
		}
		raw := fmt.Sprintf("\n# comment line\nnot-a-digest  ignored.zip\n%s%s%s\n", writtenDigest, sep, name)
		parsed := parseSums(raw)
		gotDigest, ok := parsed[name]
		if !ok || gotDigest != digest || len(parsed) != 1 {
			t.Logf("parseSums(%q) = %v, want {%q: %q}", raw, parsed, name, digest)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
