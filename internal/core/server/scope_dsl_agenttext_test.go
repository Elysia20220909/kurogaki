package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/defense/evidence"
)

func decodeJSONError(t *testing.T, label string, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: 応答が JSON ではありません (%d): %v (%s)", label, rec.Code, err, rec.Body.String())
	}
	return body.Error
}

func assertHTTPJapaneseError(t *testing.T, label string, rec *httptest.ResponseRecorder, wantStatus int) string {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("%s: status = %d, want %d (body=%s)", label, rec.Code, wantStatus, rec.Body.String())
	}
	msg := decodeJSONError(t, label, rec)
	assertJapaneseError(t, label, msg)
	if !containsKana(msg) {
		t.Errorf("%s: 画面の文言にかながありません: %q", label, msg)
	}
	return msg
}

// 資産の DSL・会社範囲・タスク範囲・証跡スナップショットの検証エラーは、
// HTTP の応答では locale.Display で日本語を返し、エラー値自体の Error()（エージェント向け）は
// 原文のまま 1 バイトも変えない。DB に触れる前に返る経路を直接動かす。
func TestScopeAndDSLHTTPErrorsShowJapaneseWhileAgentTextStays(t *testing.T) {
	s := &Server{
		m: &Manager{
			pg:     &db.DB{},
			assets: &db.AssetStore{},
			tasks:  map[string]*Task{"1": {ID: "1"}},
		},
	}

	t.Run("GET /api/assets invalid DSL", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/assets?dsl=port=x", nil)
		rec := httptest.NewRecorder()
		s.listAssets(rec, req)
		assertHTTPJapaneseError(t, "list_assets_dsl", rec, http.StatusBadRequest)
	})

	t.Run("GET /api/assets excessive DSL clauses", func(t *testing.T) {
		many := strings.TrimSuffix(strings.Repeat("a+OR+", 257), "+OR+")
		req := httptest.NewRequest(http.MethodGet, "/api/assets?dsl="+many, nil)
		rec := httptest.NewRecorder()
		s.listAssets(rec, req)
		assertHTTPJapaneseError(t, "list_assets_dsl_too_many_clauses", rec, http.StatusBadRequest)
	})

	t.Run("POST /api/companies oversized scope", func(t *testing.T) {
		raw, err := json.Marshal(map[string]any{
			"name": "Bounds Check Corp",
			"scope": []map[string]string{{
				"kind": "keyword", "value": strings.Repeat("a", db.MaxCompanyScopeRawRunes+1),
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/companies", bytes.NewReader(raw))
		rec := httptest.NewRecorder()
		s.createCompany(rec, req)
		assertHTTPJapaneseError(t, "create_company_bounds", rec, http.StatusBadRequest)
	})

	t.Run("POST /api/companies/{id}/scope reset invalid rule", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/companies/1/scope",
			strings.NewReader(`{"reset":true,"scope":[{"kind":"domain","value":"co.uk"}]}`))
		req.SetPathValue("id", "1")
		rec := httptest.NewRecorder()
		s.addCompanyScope(rec, req)
		assertHTTPJapaneseError(t, "add_company_scope_reset_invalid", rec, http.StatusBadRequest)
	})

	t.Run("POST /api/tasks/{id}/scope invalid root_domain", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/1/scope",
			strings.NewReader(`{"kind":"root_domain","value":":"}`))
		req.SetPathValue("id", "1")
		rec := httptest.NewRecorder()
		s.taskScopeAdd(rec, req)
		assertHTTPJapaneseError(t, "task_scope_add_invalid", rec, http.StatusBadRequest)
	})

	t.Run("writeTaskAssetError invalid scope", func(t *testing.T) {
		_, err := (&db.AssetStore{}).RegisterTaskAssetScopes(1, []db.ScopeInput{
			{Kind: "domain", Value: "co.uk"},
		})
		if err == nil {
			t.Fatal("エラーを期待しましたが nil でした")
		}
		rec := httptest.NewRecorder()
		writeTaskAssetError(rec, err)
		assertHTTPJapaneseError(t, "task_asset_scope_invalid", rec, http.StatusBadRequest)
	})

	t.Run("evidenceError snapshot hash mismatch", func(t *testing.T) {
		err := db.InsertEvidenceSnapshotTx(nil, db.TrafficEvidenceSnapshot{ID: "x"})
		if err == nil {
			t.Fatal("エラーを期待しましたが nil でした")
		}
		if got, want := err.Error(), "证据快照元数据哈希不匹配"; got != want {
			t.Fatalf("Error() = %q, want %q", got, want)
		}
		rec := httptest.NewRecorder()
		evidenceError(rec, err)
		assertHTTPJapaneseError(t, "evidence_snapshot_hash", rec, http.StatusUnprocessableEntity)
	})

	t.Run("evidenceError body verify failure", func(t *testing.T) {
		dir := t.TempDir()
		hash := strings.Repeat("a", 64)
		blobDir := filepath.Join(dir, "blobs", hash[:2])
		if err := os.MkdirAll(blobDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(blobDir, hash+".bin"), []byte("tampered"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := evidence.New(nil, nil, dir).OpenBody(db.TrafficEvidenceSnapshot{
			ReqHash: hash,
			ReqLen:  8,
		}, "request")
		if err == nil {
			t.Fatal("エラーを期待しましたが nil でした")
		}
		if got, want := err.Error(), "证据正文校验失败: "+hash; got != want {
			t.Fatalf("Error() = %q, want %q", got, want)
		}
		rec := httptest.NewRecorder()
		evidenceError(rec, err)
		assertHTTPJapaneseError(t, "evidence_body_verify", rec, http.StatusUnprocessableEntity)
	})
}

// displayErrors は、会社範囲 API の scope_errors / errors に載せる []error を日本語へ変換する。
func TestDisplayErrorsConvertsAgentErrorsToJapanese(t *testing.T) {
	_, err := db.ParseScopeInput(db.ScopeInput{Kind: "domain", Value: "co.uk"})
	if err == nil {
		t.Fatal("エラーを期待しましたが nil でした")
	}
	wrapped := locale.AgentErrorf("%s: %w", "%s: %w", "co.uk", err)
	got := displayErrors([]error{wrapped})
	if len(got) != 1 {
		t.Fatalf("displayErrors = %q, want 1 item", got)
	}
	assertJapaneseError(t, "display_errors", got[0])
	if !containsKana(got[0]) || !strings.HasPrefix(got[0], "co.uk: ") {
		t.Errorf("画面の文言が日本語の「値: 原因」になっていません: %q", got[0])
	}
	if want := "co.uk: 不能用裸 TLD 作为范围: co.uk"; wrapped.Error() != want {
		t.Errorf("Error() = %q, want %q", wrapped.Error(), want)
	}
}
