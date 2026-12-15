package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// decodeErrorField pulls the "error" string out of a writeErr JSON body so the
// Japanese-ness of the user-facing message can be asserted.
func decodeErrorField(t *testing.T, body []byte) string {
	t.Helper()
	var resp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("応答 JSON の解析に失敗しました: %v (本文 %s)", err, body)
	}
	return resp.Error
}

// TestTaskCategoryErrorConstantsLocalized pins that every user-facing error
// literal in task_categories.go is Japanese (Japanese script present, no Hangul, no simplified-Chinese-only character). If
// anyone reverts one to Chinese, this fails.
func TestTaskCategoryErrorConstantsLocalized(t *testing.T) {
	cases := map[string]string{
		"errTaskCatRequestTooLarge": errTaskCatRequestTooLarge,
		"errTaskCatNameEmpty":       errTaskCatNameEmpty,
		"errTaskCatNameTooLong":     errTaskCatNameTooLong,
		"errTaskCatNameConflict":    errTaskCatNameConflict,
		"errTaskCatInvalidID":       errTaskCatInvalidID,
		"errTaskCatBatchSizeFmt":    fmt.Sprintf(errTaskCatBatchSizeFmt, db.MaxTaskCategoryBatchSize),
	}
	for label, msg := range cases {
		assertJapaneseError(t, label, msg)
	}
}

// TestTaskCategoryResponsesLocalized drives the validators that never touch the
// database and confirms the Japanese message actually lands in the HTTP body. The
// request decoder and id parser work on the body alone, writeTaskCategoryError
// maps a db sentinel, and the batch-size guard returns before s.m is read.
func TestTaskCategoryResponsesLocalized(t *testing.T) {
	// decodeTaskCategoryRequest — body-only validation, no DB.
	decodeCase := func(name, body string) string {
		req := httptest.NewRequest(http.MethodPost, "/api/task-categories", strings.NewReader(body))
		rec := httptest.NewRecorder()
		if _, ok := decodeTaskCategoryRequest(rec, req); ok {
			t.Fatalf("%s: 検証が通ってはいけません (status=%d)", name, rec.Code)
		}
		return decodeErrorField(t, rec.Body.Bytes())
	}
	assertJapaneseError(t, "name-empty", decodeCase("name-empty", `{"name":"   "}`))
	assertJapaneseError(t, "name-too-long",
		decodeCase("name-too-long", `{"name":"`+strings.Repeat("あ", db.MaxTaskCategoryNameRunes+1)+`"}`))
	// The body exceeds maxTaskCategoryRequestBytes, so MaxBytesReader errors mid-decode.
	assertJapaneseError(t, "too-large",
		decodeCase("too-large", `{"name":"`+strings.Repeat("a", maxTaskCategoryRequestBytes+1)+`"}`))

	// parseCategoryIDField — a zero/negative category_id is rejected.
	rec := httptest.NewRecorder()
	if _, ok := parseCategoryIDField(rec, json.RawMessage("0")); ok {
		t.Fatal("invalid id が通ってはいけません")
	}
	assertJapaneseError(t, "invalid-id", decodeErrorField(t, rec.Body.Bytes()))

	// writeTaskCategoryError — the name-conflict sentinel maps to the Japanese 409.
	rec = httptest.NewRecorder()
	writeTaskCategoryError(rec, db.ErrTaskCategoryNameConflict)
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflict status=%d, want 409", rec.Code)
	}
	assertJapaneseError(t, "name-conflict", decodeErrorField(t, rec.Body.Bytes()))

	// Batch move — an empty selection is rejected before any DB access, so a
	// zero-value Server reaches the guard without dereferencing s.m.
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/category/batch",
		strings.NewReader(`{"task_ids":[],"category_id":null}`))
	rec = httptest.NewRecorder()
	(&Server{}).updateTasksCategoryBatch(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty batch status=%d, want 400 (body %s)", rec.Code, rec.Body.String())
	}
	assertJapaneseError(t, "batch-size", decodeErrorField(t, rec.Body.Bytes()))
}
