package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/security/selfupdate"
)

// releaseCache 是保护 GitHub 配额的那一层：未认证的 API 只有 60 次/小时/IP，
// 而顶栏的"有新版本"提示每次整页加载都会查一次。缓存一旦失效，用户多开几个
// 标签页就会把配额耗光，之后真想更新反而查不动。

func newTestCache(fetch func(context.Context, *http.Client) (*selfupdate.Release, error)) *releaseCache {
	return &releaseCache{fetch: fetch}
}

func TestUpdateApplyRequiresConfirmedRelease(t *testing.T) {
	cache, hub, version := relCache, updHub, BuildVersion
	t.Cleanup(func() { relCache, updHub, BuildVersion = cache, hub, version })
	BuildVersion = "1.0.0"
	latest := &selfupdate.Release{TagName: "v1.2.0"}
	calls := 0
	relCache = newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return latest, nil
	})
	updHub = &updateHub{cur: updateProgress{Phase: selfupdate.PhaseIdle}}
	s := &Server{m: &Manager{}}
	for _, tc := range []struct {
		body   string
		status int
	}{
		{"", 400},
		{`{}`, 400},
		{`{"target":"invalid"}`, 400},
		{`{"target":"v1.1.0"}`, 409},
	} {
		w := httptest.NewRecorder()
		s.updateApply(w, httptest.NewRequest("POST", "/api/update/apply", strings.NewReader(tc.body)))
		if w.Code != tc.status {
			t.Fatalf("apply %q: got status %d, want %d", tc.body, w.Code, tc.status)
		}
		if progress, running := updHub.snapshot(); running || progress.Phase != selfupdate.PhaseIdle {
			t.Fatal("an unconfirmed update started")
		}
	}
	if calls != 1 {
		t.Fatalf("release lookup count = %d, want 1", calls)
	}
}

func TestUpdateOperationsShareReservation(t *testing.T) {
	hub := updHub
	t.Cleanup(func() { updHub = hub })
	s := &Server{}
	assertConflict := func(t *testing.T) {
		t.Helper()
		for _, handler := range []func(http.ResponseWriter, *http.Request){s.updateApply, s.updateRollback} {
			w := httptest.NewRecorder()
			handler(w, httptest.NewRequest("POST", "/api/update/apply", strings.NewReader(`{"target":"v1.2.0"}`)))
			if w.Code != http.StatusConflict {
				t.Fatalf("conflicting request got %d", w.Code)
			}
		}
	}
	for _, operation := range []struct {
		name    string
		version string
	}{{"apply", "v1.2.0"}, {"rollback", ""}} {
		t.Run(operation.name, func(t *testing.T) {
			updHub = &updateHub{}
			start := make(chan struct{})
			claims := make(chan bool, 2)
			for range 2 {
				go func() {
					<-start
					claims <- updHub.begin(operation.version)
				}()
			}
			close(start)
			if first, second := <-claims, <-claims; first == second {
				t.Fatal("exactly one operation must acquire the reservation")
			}
			assertConflict(t)
			if operation.version == "" {
				updHub.release()
			} else {
				updHub.finish(errors.New("test staging failure"))
			}
			if !updHub.begin("v1.2.0") {
				t.Fatal("failed operation prevented a retry")
			}
			updHub.finish(nil)
			if progress, running := updHub.snapshot(); !running || progress.Phase != selfupdate.PhaseStaged {
				t.Fatal("staged update must retain its reservation until exit")
			}
			assertConflict(t)
		})
	}
}

type updateRT func(*http.Request) (*http.Response, error)

func (f updateRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpdateCheckSeparatesNoReleaseFromNetwork(t *testing.T) {
	prev := relCache
	t.Cleanup(func() { relCache = prev })

	noReleaseClient := &http.Client{Transport: updateRT(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusNotFound,
			Body:       io.NopCloser(strings.NewReader(`{"message":"Not Found"}`)),
			Header:     make(http.Header),
		}, nil
	})}
	relCache = newTestCache(func(ctx context.Context, _ *http.Client) (*selfupdate.Release, error) {
		return selfupdate.FetchLatest(ctx, noReleaseClient)
	})

	s := &Server{m: &Manager{}}
	req := httptest.NewRequest(http.MethodGet, "/api/update/check?force=1", nil)
	rec := httptest.NewRecorder()
	s.updateCheck(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["repo"] != selfupdate.Repo {
		t.Fatalf("repo = %v, want %s", body["repo"], selfupdate.Repo)
	}
	if body["repo"] != "Elysia20220909/liminwall" {
		t.Fatalf("repo = %v", body["repo"])
	}
	if body["error_kind"] != selfupdate.KindNoRelease {
		t.Fatalf("error_kind = %v, body = %s", body["error_kind"], rec.Body.String())
	}
	msg, _ := body["error"].(string)
	if strings.Contains(msg, "プロキシ") || strings.Contains(msg, "接続できません") {
		t.Fatalf("正式リリースなしを接続エラーとして返しています: %q", msg)
	}
	if !strings.Contains(msg, "正式なリリースがありません") {
		t.Fatalf("正式リリースなしの文面がありません: %q", msg)
	}
	// 認証なしの GitHub API は、非公開のリポジトリーにも 404 を返す。どちらかは区別できない。
	if !strings.Contains(msg, "非公開") {
		t.Fatalf("リポジトリーが非公開の場合に触れていません: %q", msg)
	}

	netClient := &http.Client{Transport: updateRT(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial tcp: connection refused")
	})}
	relCache = newTestCache(func(ctx context.Context, _ *http.Client) (*selfupdate.Release, error) {
		return selfupdate.FetchLatest(ctx, netClient)
	})
	rec = httptest.NewRecorder()
	s.updateCheck(rec, req)
	body = map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["error_kind"] != selfupdate.KindNetwork {
		t.Fatalf("error_kind = %v, body = %s", body["error_kind"], rec.Body.String())
	}
	msg, _ = body["error"].(string)
	if !strings.Contains(msg, "グローバルプロキシ") {
		t.Fatalf("ネットワーク障害ではプロキシ案内を残します: %q", msg)
	}
}

func TestReleaseCacheServesFromCache(t *testing.T) {
	calls := 0
	c := newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return &selfupdate.Release{TagName: "v0.3.8"}, nil
	})

	for range 5 {
		rel, err := c.get(t.Context(), nil, false)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		if rel.TagName != "v0.3.8" {
			t.Fatalf("TagName = %q", rel.TagName)
		}
	}
	if calls != 1 {
		t.Errorf("5 次查询只应回源 1 次，实际 %d 次", calls)
	}
}

func TestReleaseCacheForceBypasses(t *testing.T) {
	calls := 0
	c := newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return &selfupdate.Release{TagName: "v0.3.8"}, nil
	})

	if _, err := c.get(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}
	// 用户点「检查更新」必须拿到实时结果，否则刚发布的版本要等缓存过期才看得见。
	if _, err := c.get(t.Context(), nil, true); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("force 应绕过缓存，期望回源 2 次，实际 %d 次", calls)
	}
}

func TestReleaseCacheExpiresAfterTTL(t *testing.T) {
	calls := 0
	c := newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return &selfupdate.Release{TagName: "v0.3.8"}, nil
	})

	if _, err := c.get(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}
	// 把落库时间往前拨到刚过期，模拟 TTL 到点。
	c.at = time.Now().Add(-releaseTTL - time.Second)
	if _, err := c.get(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("TTL 过期后应重新回源，期望 2 次，实际 %d 次", calls)
	}
}

func TestReleaseCacheUsesShorterTTLForErrors(t *testing.T) {
	calls := 0
	c := newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return nil, errors.New("github 不可达")
	})

	if _, err := c.get(t.Context(), nil, false); err == nil {
		t.Fatal("期望返回错误")
	}
	// 失败结果也要缓存一会儿，否则 GitHub 不可达时每次页面加载都白等一次超时。
	if _, err := c.get(t.Context(), nil, false); err == nil {
		t.Fatal("期望返回错误")
	}
	if calls != 1 {
		t.Errorf("错误应短时缓存，期望回源 1 次，实际 %d 次", calls)
	}

	// 但错误的 TTL 必须明显短于成功的，网络恢复后要能很快自愈。
	if releaseErrTTL >= releaseTTL {
		t.Fatalf("错误 TTL(%v) 必须短于成功 TTL(%v)", releaseErrTTL, releaseTTL)
	}
	c.at = time.Now().Add(-releaseErrTTL - time.Second)
	if _, err := c.get(t.Context(), nil, false); err == nil {
		t.Fatal("期望返回错误")
	}
	if calls != 2 {
		t.Errorf("错误 TTL 过期后应重试，期望 2 次，实际 %d 次", calls)
	}
}

func TestReleaseCacheDoesNotPoisonOnCallerCancel(t *testing.T) {
	good := &selfupdate.Release{TagName: "v0.3.8"}
	c := newTestCache(func(ctx context.Context, _ *http.Client) (*selfupdate.Release, error) {
		return good, nil
	})
	if _, err := c.get(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}

	// 访客关掉标签页会取消请求。那不代表 GitHub 有问题，绝不能把"已取消"
	// 写进缓存——否则接下来 30 分钟内每个访客都会收到一条莫名其妙的错误。
	c.fetch = func(ctx context.Context, _ *http.Client) (*selfupdate.Release, error) {
		return nil, ctx.Err()
	}
	c.at = time.Now().Add(-releaseTTL - time.Second) // 让缓存过期，逼它回源

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.get(ctx, nil, false); err == nil {
		t.Fatal("调用方已取消时应把错误透传给它")
	}

	// 关键不变量：被取消的那一次不留下任何痕迹——缓存里既没有"已取消"这个错误，
	// 也还保着上一次的好结果。
	if c.err != nil {
		t.Fatalf("取消错误不应写进缓存，得到 %v", c.err)
	}
	if c.rel == nil || c.rel.TagName != "v0.3.8" {
		t.Fatalf("缓存应保留上一次的好结果，得到 %+v", c.rel)
	}

	// 那次取消没换来任何新数据，所以下一个访客理应重新回源——而且能正常拿到结果，
	// 不会被上一次的取消连累。
	c.fetch = func(context.Context, *http.Client) (*selfupdate.Release, error) {
		return good, nil
	}
	rel, err := c.get(t.Context(), nil, false)
	if err != nil {
		t.Fatalf("取消之后的正常请求不应报错: %v", err)
	}
	if rel == nil || rel.TagName != "v0.3.8" {
		t.Fatalf("应拿到正常结果，得到 %+v", rel)
	}
}
