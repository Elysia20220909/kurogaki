package server

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// paddedValue returns a JSON value with leading and inner whitespace, exactly size bytes long
// (size >= len(core)). The padding is leading, so the decoder must read past it to finish the
// value: a body over the limit cannot be decoded within it.
func paddedValue(rng *rand.Rand, size int) []byte {
	cores := []string{`{"a":1}`, `[1,2,3]`, `"text"`, `null`, `true`, `{"k":[{"x":"y"}]}`, `{`, `{"a":}`, `nul`}
	core := cores[rng.IntN(len(cores))]
	ws := []byte{' ', '\t', '\n', '\r'}
	pad := size - len(core)
	out := make([]byte, 0, size)
	for range pad {
		out = append(out, ws[rng.IntN(len(ws))])
	}
	return append(out, core...)
}

// #187 (1): decode returns *http.MaxBytesError for any body over maxJSONRequestBytes, and the
// same result as an unlimited json.Decoder at or under it. rejectTooLarge is true only for errors
// that wrap a MaxBytesError.
func TestPBT187DecodeLimitAndRejectTooLarge(t *testing.T) {
	rng := rand.New(rand.NewPCG(187, 1))
	sizes := []int{16, 100, 4 << 10, maxJSONRequestBytes - 1, maxJSONRequestBytes, maxJSONRequestBytes + 1, maxJSONRequestBytes + 1 + rng.IntN(4096)}
	for iter := range 24 {
		size := sizes[iter%len(sizes)]
		body := paddedValue(rng, size)

		var got any
		err := decode(httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)), &got)
		var tooLarge *http.MaxBytesError
		if size > maxJSONRequestBytes {
			if !errors.As(err, &tooLarge) {
				t.Fatalf("iter %d size %d: decode err = %v, want *http.MaxBytesError", iter, size, err)
			}
			if !rejectTooLarge(httptest.NewRecorder(), err) {
				t.Fatalf("iter %d: rejectTooLarge(%v) = false", iter, err)
			}
			continue
		}
		var want any
		wantErr := json.NewDecoder(bytes.NewReader(body)).Decode(&want)
		if (err == nil) != (wantErr == nil) || (err != nil && err.Error() != wantErr.Error()) {
			t.Fatalf("iter %d size %d: decode err = %v, unlimited decoder err = %v", iter, size, err, wantErr)
		}
		if gb, _ := json.Marshal(got); string(gb) != string(must(json.Marshal(want))) {
			t.Fatalf("iter %d size %d: decode value %s, unlimited %s", iter, size, gb, must(json.Marshal(want)))
		}
		if errors.As(err, &tooLarge) {
			t.Fatalf("iter %d size %d: body within the limit got MaxBytesError", iter, size)
		}
	}

	// rejectTooLarge: true iff the error chain holds a MaxBytesError; writes 413 only then.
	for iter := range 300 {
		var err error
		wraps := rng.IntN(2) == 0
		if wraps {
			err = &http.MaxBytesError{Limit: int64(rng.IntN(1 << 20))}
		} else {
			err = []error{io.EOF, io.ErrUnexpectedEOF, errors.New("http: request body too large"), &json.SyntaxError{}, fs.ErrNotExist}[rng.IntN(5)]
		}
		for range rng.IntN(4) {
			err = fmt.Errorf("layer %d: %w", rng.IntN(100), err)
		}
		w := httptest.NewRecorder()
		if got := rejectTooLarge(w, err); got != wraps {
			t.Fatalf("iter %d: rejectTooLarge(%v) = %v, want %v", iter, err, got, wraps)
		}
		if wraps != (w.Code == http.StatusRequestEntityTooLarge && w.Body.Len() > 0) {
			t.Fatalf("iter %d: wraps=%v but status %d", iter, wraps, w.Code)
		}
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// #187 (2): the login entrypoint answers 413 for any body over maxAuthRequestBytes before it
// looks at the database (the server's database refuses every connection, so touching it gives 500).
// decodeAuthRequest itself refuses any body over the auth limit.
func TestPBT187AuthBodyLimit(t *testing.T) {
	rng := rand.New(rand.NewPCG(187, 2))
	for iter := range 40 {
		size := maxAuthRequestBytes + 1 + rng.IntN(64<<10)
		body := paddedValue(rng, size)

		s := pbtServerWithoutDatabase(t)
		w := httptest.NewRecorder()
		s.authLogin(w, httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body)))
		if w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("iter %d size %d: login status %d, want 413", iter, size, w.Code)
		}
		if n := len(s.loginLimiter.entries); n != 0 {
			t.Fatalf("iter %d: an oversized login was counted (%d entries)", iter, n)
		}

		w2 := httptest.NewRecorder()
		var v map[string]any
		if decodeAuthRequest(w2, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)), &v) || w2.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("iter %d size %d: decodeAuthRequest status %d, want 413", iter, size, w2.Code)
		}
	}
}

// #187 (3): lockedFor counts nothing. For any sequence of acquire, reset and lockedFor, the
// acquire results equal those of the same sequence without lockedFor. When lockedFor says
// locked, an acquire at the same instant is refused too.
func TestPBT187LockedForCountsNothing(t *testing.T) {
	rng := rand.New(rand.NewPCG(187, 3))
	keys := []string{"10.0.0.1", "10.0.0.2", "2001:db8::/64"}
	for seq := range 200 {
		var with, without loginLimiter
		now := time.Unix(1_800_000_000, 0)
		for step := range 60 {
			now = now.Add(time.Duration(rng.IntN(40)) * time.Second)
			key := keys[rng.IntN(len(keys))]
			switch rng.IntN(5) {
			case 0, 1:
				ra, oka := with.acquire(key, now)
				rb, okb := without.acquire(key, now)
				if oka != okb || ra != rb {
					t.Fatalf("seq %d step %d: acquire diverged (%v,%v) vs (%v,%v)", seq, step, ra, oka, rb, okb)
				}
			case 2:
				with.reset(key)
				without.reset(key)
			default:
				before := len(with.entries)
				retry, locked := with.lockedFor(key, now)
				if len(with.entries) != before {
					t.Fatalf("seq %d step %d: lockedFor created an entry", seq, step)
				}
				if locked {
					if retry <= 0 {
						t.Fatalf("seq %d step %d: locked with retryAfter %v", seq, step, retry)
					}
					if _, ok := with.acquire(key, now); ok {
						t.Fatalf("seq %d step %d: lockedFor said locked, acquire at the same instant succeeded", seq, step)
					}
					if _, ok := without.acquire(key, now); ok {
						t.Fatalf("seq %d step %d: the reference limiter was not locked", seq, step)
					}
				}
			}
		}
	}
}

// #187 (4): a locked-out login gets 429 for any body and reads none of it.
func TestPBT187LockedOutLoginReadsNoBody(t *testing.T) {
	rng := rand.New(rand.NewPCG(187, 4))
	for iter := range 50 {
		s := pbtServerWithoutDatabase(t)
		body := &pbtCountingBody{Reader: bytes.NewReader(paddedValue(rng, 16+rng.IntN(64<<10)))}
		r := httptest.NewRequest(http.MethodPost, "/api/auth/login", body)
		key := loginClientKey(r)
		now := time.Now()
		for range loginFreeAttempts {
			s.loginLimiter.acquire(key, now)
		}
		w := httptest.NewRecorder()
		s.authLogin(w, r)
		if w.Code != http.StatusTooManyRequests || body.read != 0 {
			t.Fatalf("iter %d: status %d, read %d bytes; want 429 and 0", iter, w.Code, body.read)
		}
	}
}

// pbtRefusingConnector is a database that refuses every connection: touching it gives 500.
// Kept separate from the helpers of request_body_limit_test.go, so this file also builds on
// the tree before #187 (the pre-fix check).
type pbtRefusingConnector struct{}

func (pbtRefusingConnector) Connect(context.Context) (driver.Conn, error) {
	return nil, errors.New("no database in this test")
}
func (pbtRefusingConnector) Driver() driver.Driver { return nil }

func pbtServerWithoutDatabase(t *testing.T) *Server {
	t.Helper()
	store := sql.OpenDB(pbtRefusingConnector{})
	t.Cleanup(func() { store.Close() })
	return &Server{m: &Manager{pg: &db.DB{DB: store}}}
}

// pbtCountingBody counts the bytes read from a request body.
type pbtCountingBody struct {
	io.Reader
	read int
}

func (b *pbtCountingBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read += n
	return n, err
}
