package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// Repo 是页面一键更新的发布源（owner/name）。必须指向本仓库
// Elysia20220909/liminwall。
// GET /releases/latest 返回 404，界面会把「还没有正式发布」误报成网络故障。
//
// 写死而不是做成配置项：更新源可配等于给任何能改配置的人一条远程代码执行通道，
// 对一个渗透测试平台来说这个口子开不得。
//
// Go module path は github.com/Elysia20220909/liminwall（外部依存 github.com/Autumn-27/norma）です。
// 仍是模块路径，不能因为更换发布源而改写 import。
const Repo = "Elysia20220909/liminwall"

// latestURL 是 GitHub 的"最新正式版"接口。它会自动跳过 prerelease 和 draft。
const latestURL = "https://api.github.com/repos/" + Repo + "/releases/latest"

// allowedHosts 是发布包下载的域名白名单。配合下面的 checkRedirect，
// 任何一跳被重定向到名单外的主机都会直接失败——这是防止 DNS 污染 / 中间人
// 把二进制换掉的第一道闸门，第二道是 SHA256SUMS 比对。
//
// 名单按主机名而不是仓库路径匹配。本仓库 Release 的 browser_download_url
// 仍是 https://github.com/<Repo>/releases/download/...，随后跳到下面的对象存储。
var allowedHosts = map[string]bool{
	"api.github.com":                       true,
	"github.com":                           true,
	"objects.githubusercontent.com":        true, // release 资产实际落地的对象存储
	"release-assets.githubusercontent.com": true,
	"raw.githubusercontent.com":            true,
}

// 更新检查失败时，UI 用这个分类决定要不要提示「配置全局代理」。
// 只有传输失败才是网络问题。仓库存在但还没有正式 Release（/releases/latest 为 404）
// 不是网络故障，不能建议改代理。
const (
	KindNetwork   = "network"
	KindNoRelease = "no_release"
	KindOther     = "other"
)

// kindError 把失败原因和给用户看的日文句子绑在一起。Error() 只返回日文句子，
// 分类走 Classify，避免把 "network" 之类的英文词拼进界面。
type kindError struct {
	kind string
	err  error
}

func (e *kindError) Error() string {
	if e == nil || e.err == nil {
		return ""
	}
	return e.err.Error()
}

func (e *kindError) Unwrap() error { return e.err }

func classifyError(kind string, err error) error {
	if err == nil {
		return nil
	}
	return &kindError{kind: kind, err: err}
}

// Classify 报告 FetchLatest 的失败该怎么展示。
// 无法识别的错误一律是 KindOther，这样界面不会默认建议配置代理。
func Classify(err error) string {
	var ke *kindError
	if errors.As(err, &ke) && ke.kind != "" {
		return ke.kind
	}
	if err == nil {
		return ""
	}
	return KindOther
}

// Release 是 GitHub Release 里我们关心的字段。
type Release struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	HTMLURL     string    `json:"html_url"`
	Assets      []Asset   `json:"assets"`
}

// Asset 是 Release 上挂的一个文件。
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

// NewClient 构造一个只认 GitHub 域名的 HTTP 客户端。proxy 为空则直连。
//
// 刻意不复用默认 Transport：升级链路必须强制走 TLS 且校验证书，不能被别处
// 设置的 InsecureSkipVerify 之类影响到。
func NewClient(proxy string) *http.Client {
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	if p := strings.TrimSpace(proxy); p != "" {
		if pu, err := url.Parse(p); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   30 * time.Minute, // 下载整包，不能按请求级超时卡死
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New(locale.T("リダイレクトの回数が多すぎます"))
			}
			return checkURL(req.URL)
		},
	}
}

// checkURL 强制 https + 域名白名单。
func checkURL(u *url.URL) error {
	if u.Scheme != "https" {
		return fmt.Errorf(locale.T("HTTPS ではないアドレスを拒否します: %s"), u.Scheme+"://"+u.Host)
	}
	if !allowedHosts[strings.ToLower(u.Hostname())] {
		return fmt.Errorf(locale.T("GitHub のドメインではないアドレスを拒否します: %s"), u.Hostname())
	}
	return nil
}

// FetchLatest 查询最新正式版。
func FetchLatest(ctx context.Context, c *http.Client) (*Release, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, latestURL, nil)
	if err != nil {
		return nil, err
	}
	if err := checkURL(req.URL); err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "liminwall-selfupdate")

	resp, err := c.Do(req)
	if err != nil {
		// 拨号、TLS、超时、代理连不上，才是网络错误。提示代理只放在这一支。
		return nil, classifyError(KindNetwork, fmt.Errorf(locale.T("GitHub に接続できませんでした(システム設定でグローバルプロキシを設定できます): %w"), err))
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusForbidden, resp.StatusCode == http.StatusTooManyRequests:
		// 未认证的 GitHub API 是每 IP 每小时 60 次，共用出口 IP 时很容易撞上。
		return nil, classifyError(KindOther, errors.New(locale.T("GitHub API のリクエスト制限にかかりました(1時間あたり60回)。しばらくしてから、もう一度お試しください")))
	case resp.StatusCode == http.StatusNotFound:
		// 仓库存在但还没有非 draft、非 prerelease 的正式版时，GitHub 对 /releases/latest 返回 404。
		// 这不是连不上，不能建议用户去改全局代理。
		// 認証なしの API は、非公開のリポジトリーにも同じ 404 を返すので、区別できない。
		return nil, classifyError(KindNoRelease, fmt.Errorf(locale.T("リポジトリー %s には、まだ正式なリリースがありません(リポジトリーが非公開の場合も、この表示になります)"), Repo))
	case resp.StatusCode != http.StatusOK:
		return nil, classifyError(KindOther, fmt.Errorf(locale.T("GitHub の応答コード %d"), resp.StatusCode))
	}

	var rel Release
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, classifyError(KindOther, fmt.Errorf(locale.T("Release の解釈に失敗しました: %w"), err))
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return nil, classifyError(KindOther, errors.New(locale.T("Release に tag がありません")))
	}
	return &rel, nil
}

// AssetName 返回当前平台对应的发布包名，与 build.sh 的 package_binary 保持一致：
// liminwall-<版本>-<os>-<arch>.zip（版本号不带 v 前缀）。
func AssetName(tag, goos, goarch string) string {
	return fmt.Sprintf("liminwall-%s-%s-%s.zip", strings.TrimPrefix(tag, "v"), goos, goarch)
}

// FindAsset 在 Release 里按名字找资产。
func (r *Release) FindAsset(name string) (Asset, bool) {
	for _, a := range r.Assets {
		if strings.EqualFold(a.Name, name) {
			return a, true
		}
	}
	return Asset{}, false
}
