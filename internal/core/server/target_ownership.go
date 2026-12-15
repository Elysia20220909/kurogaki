package server

import (
	"database/sql"
	"errors"
	"log"
	"net"
	"net/http"

	"github.com/Elysia20220909/liminwall/internal/containment/ownercheck"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// Ownership of public targets (RFC 0002 stage 4). People start a challenge, publish the token as
// a DNS TXT record or a file, and ask AegisLoop to check it. The asset and connection gates open
// a public target only while a verification covers it.

// ownershipView is a challenge plus what to publish for it.
type ownershipView struct {
	db.TargetOwnership
	Challenge ownershipChallenge `json:"challenge"`
}

type ownershipChallenge struct {
	DNSName  string `json:"dns_name,omitempty"`
	DNSValue string `json:"dns_value,omitempty"`
	URL      string `json:"url,omitempty"`
}

func viewOwnership(o db.TargetOwnership) ownershipView {
	v := ownershipView{TargetOwnership: o}
	if o.Method == "dns" {
		v.Challenge.DNSName = ownercheck.ChallengeName(o.Value)
		v.Challenge.DNSValue = ownercheck.ChallengeValue(o.Token)
		return v
	}
	scheme, host := "https", o.Value
	if ip := net.ParseIP(o.Value); ip != nil {
		scheme = "http" // the check fetches an IP over plain HTTP only
		if ip.To4() == nil {
			host = "[" + o.Value + "]"
		}
	}
	v.Challenge.URL = scheme + "://" + host + ownercheck.ChallengePath(o.Token)
	return v
}

func (s *Server) verifier() *ownercheck.Verifier {
	if s.ownerCheck != nil {
		return s.ownerCheck
	}
	return &ownercheck.Verifier{}
}

func (s *Server) listTargetOwnership(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rows, err := pg.ListTargetOwnerships()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]ownershipView, 0, len(rows))
	for _, o := range rows {
		out = append(out, viewOwnership(o))
	}
	writeJSON(w, 200, out)
}

func (s *Server) createTargetOwnership(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Method string `json:"method"`
	}
	if err := decode(r, &req); err != nil {
		writeDecodeErr(w, err)
		return
	}
	o, err := pg.CreateTargetOwnership(req.Kind, req.Value, req.Method)
	if err != nil {
		writeErr(w, 400, err.Error()) // every error here is a refused input
		return
	}
	writeJSON(w, 200, viewOwnership(o))
}

// verifyTargetOwnership runs the check now and records its outcome either way: 200 when the
// target is verified, 422 when the check failed (the reason is in last_error).
func (s *Server) verifyTargetOwnership(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad id")
		return
	}
	o, err := pg.GetTargetOwnership(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	v := s.verifier()
	var checkErr error
	if o.Method == "dns" {
		checkErr = v.VerifyDNS(r.Context(), o.Value, o.Token)
	} else {
		checkErr = v.VerifyHTTP(r.Context(), o.Value, o.Token)
	}
	log.Printf("[ownership] %s %s (%s) の確認：%v", o.Kind, o.Value, o.Method, errOrOK(checkErr))
	if err := pg.RecordOwnershipCheck(id, checkErr); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if o, err = pg.GetTargetOwnership(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	code := 200
	if checkErr != nil {
		code = 422
	}
	writeJSON(w, code, viewOwnership(o))
}

func errOrOK(err error) any {
	if err == nil {
		return "成功"
	}
	return err
}

func (s *Server) deleteTargetOwnership(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad id")
		return
	}
	if err := pg.DeleteTargetOwnership(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
