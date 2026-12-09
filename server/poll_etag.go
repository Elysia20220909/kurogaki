package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"strings"
)

// Conditional polling.
//
// The task screens poll some read endpoints every few seconds. When nothing
// changed, a poll is answered with 304 Not Modified after one snapshot query,
// instead of running the response's reads and encoding its body again.
//
// The validator (ETag) hashes everything the response is built from:
//   - PostgreSQL's current snapshot. Any commit or abort, by this process or
//     another one, changes it (db.SnapshotToken), so no write path can be
//     missed. It is read before the response's own reads.
//   - the in-memory values the handler reads, passed by the handler (the
//     resolved task and its description).
//   - the request path and query, and this server instance's epoch, so a
//     validator never carries over to another URL or across a restart.
//
// Nothing is cached on the server: a 304 is only a statement that the client's
// own copy is current. The check runs inside requireAuth, after the request is
// authenticated. A response built after a swallowed read error must call
// dropPollETag so the degraded body is not revalidated later.

// pollCacheControl lets only the requesting browser keep the body and makes it
// revalidate before every reuse.
const pollCacheControl = "private, no-cache"

func newPollEpoch() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// pollETag hashes the parts with a length prefix each, so no two different
// lists of parts produce the same input.
func pollETag(parts ...string) string {
	h := sha256.New()
	var n [binary.MaxVarintLen64]byte
	for _, p := range parts {
		h.Write(n[:binary.PutUvarint(n[:], uint64(len(p)))])
		h.Write([]byte(p))
	}
	return `W/"` + hex.EncodeToString(h.Sum(nil)[:16]) + `"`
}

// etagMatches reports whether an If-None-Match value lists etag, using the weak
// comparison RFC 9110 prescribes for If-None-Match.
func etagMatches(ifNoneMatch, etag string) bool {
	want := strings.TrimPrefix(etag, "W/")
	s := ifNoneMatch
	for {
		s = strings.TrimLeft(s, " \t,")
		if s == "" {
			return false
		}
		if s[0] == '*' {
			return true
		}
		s = strings.TrimPrefix(s, "W/")
		if s == "" || s[0] != '"' {
			return false
		}
		end := strings.IndexByte(s[1:], '"')
		if end < 0 {
			return false
		}
		if s[:end+2] == want {
			return true
		}
		s = s[end+2:]
	}
}

// revalidatePoll answers a poll whose If-None-Match is still current with 304
// and returns done=true. Otherwise it returns a writer that adds the new
// validator to a 200 response. memory lists the in-memory values the response
// depends on; the caller reads the database only after this call. Without a
// database, or when the snapshot cannot be read, the response is served in full
// without a validator.
func (s *Server) revalidatePoll(w http.ResponseWriter, r *http.Request, memory ...string) (http.ResponseWriter, bool) {
	if r.Method != http.MethodGet || s.m == nil || s.m.pg == nil {
		return w, false
	}
	snapshot, err := s.m.pg.SnapshotToken()
	if err != nil {
		return w, false
	}
	parts := append([]string{s.pollEpoch, r.URL.Path, r.URL.RawQuery, snapshot}, memory...)
	etag := pollETag(parts...)
	if etagMatches(strings.Join(r.Header.Values("If-None-Match"), ","), etag) {
		h := w.Header()
		h.Set("ETag", etag)
		h.Set("Cache-Control", pollCacheControl)
		w.WriteHeader(http.StatusNotModified)
		return w, true
	}
	return &pollETagWriter{ResponseWriter: w, etag: etag}, false
}

// dropPollETag keeps the validator off a response that was built after a read
// error the handler chose to swallow.
func dropPollETag(w http.ResponseWriter) {
	if p, ok := w.(*pollETagWriter); ok {
		p.etag = ""
	}
}

// pollETagWriter adds the validator only to a 200 response, so an error is
// never revalidated into a cached 304.
type pollETagWriter struct {
	http.ResponseWriter
	etag        string
	wroteHeader bool
}

func (p *pollETagWriter) WriteHeader(code int) {
	if !p.wroteHeader {
		p.wroteHeader = true
		if code == http.StatusOK && p.etag != "" {
			h := p.Header()
			h.Set("ETag", p.etag)
			h.Set("Cache-Control", pollCacheControl)
		}
	}
	p.ResponseWriter.WriteHeader(code)
}

func (p *pollETagWriter) Write(b []byte) (int, error) {
	if !p.wroteHeader {
		p.WriteHeader(http.StatusOK)
	}
	return p.ResponseWriter.Write(b)
}

func (p *pollETagWriter) Unwrap() http.ResponseWriter { return p.ResponseWriter }
