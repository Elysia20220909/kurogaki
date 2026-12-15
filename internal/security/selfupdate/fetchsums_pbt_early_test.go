package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"testing"
	"testing/quick"
)

// PR #70 (pre-fix compatible entry point): fetchSums must refuse any SHA256SUMS
// that lacks a valid signature from a trusted release key. Uses only symbols
// that existed before PR #70 (fetchSums, Release, Asset, Repo, sumsAsset).

type fetchSumsPBTRT func(*http.Request) (*http.Response, error)

func (f fetchSumsPBTRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFetchSumsRejectsUnsignedOrUntrustedProperty(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 200,
		Rand:     rand.New(rand.NewSource(7001)),
	}
	prop := func(seed int64, mode uint8, payload []byte) bool {
		r := rand.New(rand.NewSource(seed))
		sum := sha256.Sum256(payload)
		ver := fmt.Sprintf("%d.%d.%d", r.Intn(20), r.Intn(20), r.Intn(20))
		sums := fmt.Sprintf("%s  liminwall-%s-linux-amd64.zip\n", hex.EncodeToString(sum[:]), ver)

		base := "https://github.com/" + Repo + "/releases/download/v" + ver + "/"
		files := map[string]string{base + sumsAsset: sums}
		rel := &Release{
			TagName: "v" + ver,
			Assets:  []Asset{{Name: sumsAsset, URL: base + sumsAsset}},
		}

		switch mode % 4 {
		case 0:
			// No SHA256SUMS.sig asset at all.
		case 1:
			// Signed by a freshly generated untrusted Ed25519 key.
			_, priv, err := ed25519.GenerateKey(r)
			if err != nil {
				return false
			}
			sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(sums)))
			files[base+"SHA256SUMS.sig"] = sig
			rel.Assets = append(rel.Assets, Asset{Name: "SHA256SUMS.sig", URL: base + "SHA256SUMS.sig"})
		case 2:
			// Not valid base64.
			files[base+"SHA256SUMS.sig"] = "!!!not-base64!!!"
			rel.Assets = append(rel.Assets, Asset{Name: "SHA256SUMS.sig", URL: base + "SHA256SUMS.sig"})
		case 3:
			// Valid base64, wrong length (!= 64 bytes).
			rawLen := r.Intn(63)
			buf := make([]byte, rawLen)
			r.Read(buf)
			files[base+"SHA256SUMS.sig"] = base64.StdEncoding.EncodeToString(buf)
			rel.Assets = append(rel.Assets, Asset{Name: "SHA256SUMS.sig", URL: base + "SHA256SUMS.sig"})
		}

		client := &http.Client{Transport: fetchSumsPBTRT(func(req *http.Request) (*http.Response, error) {
			body, ok := files[req.URL.String()]
			code := http.StatusOK
			if !ok {
				code = http.StatusNotFound
			}
			return &http.Response{
				StatusCode: code,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		})}

		if got, err := fetchSums(context.Background(), client, rel); err == nil {
			t.Logf("fetchSums accepted unsigned/untrusted checksums (mode=%d): %v", mode%4, got)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
