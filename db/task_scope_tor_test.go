package db

import (
	"errors"
	"strings"
	"testing"
)

// .onion はスコープに入れない。検査は DB に触れる前に行うので、ストア無しで確かめられる。
func TestAddAgentScopeRejectsOnion(t *testing.T) {
	s := &AssetStore{}
	for _, c := range []struct{ kind, value string }{
		{"root_domain", "abcdefghijklmnop.onion"},
		{"subdomain", "www.abcdefghijklmnop.onion:8080"},
		{"subdomain", "http://abcdefghijklmnop.onion/path"},
		{"ip", "abcdefghijklmnop.onion"},
	} {
		_, err := s.AddAgentScope(1, c.kind, c.value, "", "manual")
		if err == nil || !strings.Contains(err.Error(), ".onion") {
			t.Errorf("AddAgentScope(%s, %q) err = %v, want an .onion refusal", c.kind, c.value, err)
		}
	}
}

// タスクの資産画面（RegisterTaskAssetScopes）・企業の範囲・add_scope は、すべて
// ParseScopeInput を通る。型を指定した場合も、自動判定の場合も .onion を断る。
func TestParseScopeInputRejectsOnion(t *testing.T) {
	for _, in := range []ScopeInput{
		{Kind: "domain", Value: "abcdefghijklmnop.onion"},
		{Kind: "", Value: "abcdefghijklmnop.onion"},
		{Kind: "", Value: "www.abcdefghijklmnop.onion"},
	} {
		if _, err := ParseScopeInput(in); !errors.Is(err, ErrOnionScope) {
			t.Errorf("ParseScopeInput(%+v) err = %v, want ErrOnionScope", in, err)
		}
	}
	for _, in := range []ScopeInput{
		{Kind: "domain", Value: "example.com"},
		{Kind: "keyword", Value: "onion routing vendor"}, // キーワードはホストではない
	} {
		if _, err := ParseScopeInput(in); err != nil {
			t.Errorf("ParseScopeInput(%+v) err = %v, want nil", in, err)
		}
	}
}

// 最後の砦: どの経路から来ても .onion のドメインは保存しない。DB に触れる前に
// 捨てるので、ストア無しで確かめられる（保存に進めば nil の db で落ちる）。
func TestUpsertTaskScopeDropsOnion(t *testing.T) {
	s := &AssetStore{}
	inserted, err := s.upsertTaskScopeResult(TaskScope{TaskID: 1, Kind: "subdomain", Domain: "www.abcdefghijklmnop.onion"})
	if inserted || err != nil {
		t.Errorf("upsertTaskScopeResult(.onion) = (%v, %v), want (false, nil)", inserted, err)
	}
	if err := s.AddAutoScope(1, "subdomain", "www.abcdefghijklmnop.onion", "", ""); err != nil {
		t.Errorf("AddAutoScope(.onion) must skip silently, got %v", err)
	}
}
