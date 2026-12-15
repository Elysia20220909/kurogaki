package runner

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// RFC 0004 / #175（居座り）：ランナーの HOME（/home/liminwall）と /tmp は、すべてのタスクが共有する。
// あるタスクのコマンドが置いた ~/.gitconfig などを、ほかのタスクのコマンドが読み込まないように、
// コマンドの HOME と TMPDIR を、その実行の作業用フォルダーの中に向ける。

// runFolder creates the work folder of a run (data/<rel>) and returns the data dir and the folder.
func runFolder(t *testing.T, rel ...string) (dataDir, dir string) {
	t.Helper()
	dataDir = t.TempDir()
	dir = filepath.Join(append([]string{dataDir}, rel...)...)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dataDir, dir
}

// plantLink stands in for a command that put a link where a folder is expected. Windows lets only
// privileged accounts (or developer mode) create one; there the test plants a directory junction.
func plantLink(t *testing.T, target, link string) {
	t.Helper()
	err := os.Symlink(target, link)
	if err != nil && runtime.GOOS == "windows" {
		out, jerr := exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, target).CombinedOutput()
		if jerr != nil {
			t.Skipf("cannot create a symbolic link (%v) or a junction (%v: %s) here", err, jerr, out)
		}
		err = nil
	}
	if err != nil {
		t.Fatal(err)
	}
}

func assertEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("created through the planted link: %s", filepath.Join(dir, e.Name()))
	}
}

// タスクのコマンドの HOME は、そのタスクのフォルダーの中に作る。ワーカーのフォルダー
// （tasks/<タスク>/i<意図>）から動かしても、同じタスクの HOME になる。
func TestRunHomeIsInsideTheRunsOwnFolder(t *testing.T) {
	dataDir, worker := runFolder(t, "tasks", "7", "i3")
	want := filepath.Join(dataDir, "tasks", "7", HomeDirName)
	for _, dir := range []string{filepath.Join(dataDir, "tasks", "7"), worker} {
		home, err := runHome(dataDir, dir)
		if err != nil {
			t.Fatal(err)
		}
		if home != want {
			t.Errorf("runHome(%s) = %q, want %q", dir, home, want)
		}
	}
	for _, dir := range []string{want, filepath.Join(want, "tmp")} {
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			t.Errorf("%s was not created (%v)", dir, err)
		}
	}
}

// チャットのコマンドの HOME は、その会話のフォルダーの中に作る。
func TestRunHomeOfAChatSession(t *testing.T) {
	dataDir, dir := runFolder(t, "sessions", "conv-1")
	home, err := runHome(dataDir, dir)
	if want := filepath.Join(dir, HomeDirName); err != nil || home != want {
		t.Errorf("runHome = %q, %v; want %q", home, err, want)
	}
}

// 別のタスクは、別の HOME になる。
func TestRunHomeDiffersBetweenTasks(t *testing.T) {
	dataDir, a := runFolder(t, "tasks", "7")
	b := filepath.Join(dataDir, "tasks", "8")
	if err := os.Mkdir(b, 0o755); err != nil {
		t.Fatal(err)
	}
	homeA, errA := runHome(dataDir, a)
	homeB, errB := runHome(dataDir, b)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	if homeA == "" || homeA == homeB {
		t.Errorf("task 7 and task 8 got the HOME %q and %q, want two different folders", homeA, homeB)
	}
}

// 実行のフォルダーの外から起動するもの（サーバーが自分のフォルダーから起動する stdio の MCP サーバー
// など）には、実行ごとの HOME を作らない。ランナー自身の HOME のままになる。
func TestRunHomeIsNotSetOutsideARunsFolder(t *testing.T) {
	dataDir, _ := runFolder(t, "tasks")
	for _, rel := range []string{"sessions", ".tools/x", "cmd-output/7"} {
		if err := os.MkdirAll(filepath.Join(dataDir, filepath.FromSlash(rel)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{
		dataDir,
		filepath.Join(dataDir, "tasks"),
		filepath.Join(dataDir, "sessions"),
		filepath.Join(dataDir, ".tools", "x"),
		filepath.Join(dataDir, "cmd-output", "7"),
		filepath.Join(dataDir, "tasks", "..", "..", "elsewhere"),
		filepath.Dir(dataDir),
		t.TempDir(),
	} {
		if home, err := runHome(dataDir, dir); home != "" || err != nil {
			t.Errorf("runHome(%s) = %q, %v; want no HOME of its own", dir, home, err)
		}
	}
	if home, err := runHome("", filepath.Join(dataDir, "tasks", "7")); home != "" || err != nil {
		t.Errorf("without a data dir: %q, %v; want no HOME of its own", home, err)
	}
	if _, err := os.Lstat(filepath.Join(dataDir, "tasks", HomeDirName)); err == nil {
		t.Error("a HOME was created in data/tasks itself")
	}
}

// HOME の場所にリンクが置かれていたら、エラーにする。リンクの先が、ほかのタスクの HOME でも、
// ランナーのフォルダーの外（共有の HOME など）でも、そこを HOME にしない。
func TestRunHomeRefusesALinkInItsPlace(t *testing.T) {
	for name, target := range map[string]func(dataDir string) string{
		"another task's HOME": func(dataDir string) string {
			other := filepath.Join(dataDir, "tasks", "8", HomeDirName)
			if err := os.MkdirAll(other, 0o755); err != nil {
				t.Fatal(err)
			}
			return other
		},
		"a folder outside the runner's folders": func(string) string { return t.TempDir() },
	} {
		t.Run(name, func(t *testing.T) {
			dataDir, dir := runFolder(t, "tasks", "7")
			linked := target(dataDir)
			plantLink(t, linked, filepath.Join(dir, HomeDirName))

			if home, err := runHome(dataDir, dir); err == nil {
				t.Errorf("runHome = %q with a link in the HOME's place, want an error", home)
			}
			assertEmpty(t, linked) // not even its tmp
		})
	}
}

// HOME の中の tmp（TMPDIR）がリンクのときも、エラーにする。
func TestRunHomeRefusesALinkedTmp(t *testing.T) {
	dataDir, dir := runFolder(t, "tasks", "7", HomeDirName)
	shared := t.TempDir()
	plantLink(t, shared, filepath.Join(dir, "tmp"))

	if home, err := runHome(dataDir, filepath.Dir(dir)); err == nil {
		t.Errorf("runHome = %q with a link in the tmp's place, want an error", home)
	}
}

// HOME の場所にファイルが置かれていたら、エラーにする。
func TestRunHomeRefusesAFileInItsPlace(t *testing.T) {
	dataDir, dir := runFolder(t, "tasks", "7")
	if err := os.WriteFile(filepath.Join(dir, HomeDirName), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if home, err := runHome(dataDir, dir); err == nil {
		t.Errorf("runHome = %q with a file in the HOME's place, want an error", home)
	}
}

// plantRelativeLink plants a link whose target is relative, so that it stays inside the runner's
// folder: os.Root follows it, and only looking at the link itself (realDir) refuses it. A link
// with an absolute target is refused by os.Root alone, and would not show a missing realDir.
// Windows needs a privilege for these (a junction cannot be relative): the test is skipped there,
// and runs in CI on Linux.
func plantRelativeLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create a relative symbolic link here: %v", err)
		}
		t.Fatal(err)
	}
}

// HOME の場所に、ほかのタスクの HOME を指す相対のリンクが置かれていたら、エラーにする。
// リンクはランナーのフォルダーの中にとどまるので、os.Root は断らない。断るのは realDir だけ。
func TestRunHomeRefusesARelativeLinkToAnotherTasksHome(t *testing.T) {
	dataDir, dir := runFolder(t, "tasks", "7")
	other := filepath.Join(dataDir, "tasks", "8", HomeDirName)
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	plantRelativeLink(t, filepath.Join("..", "8", HomeDirName), filepath.Join(dir, HomeDirName))

	if home, err := runHome(dataDir, dir); err == nil {
		t.Errorf("runHome = %q with a relative link to task 8's HOME in the HOME's place, want an error", home)
	}
	assertEmpty(t, other) // not even its tmp
}

// 実行のフォルダーが、ほかのタスクのフォルダーを指す相対のリンク（tasks/7 -> 8）なら、エラーにする。
func TestRunHomeRefusesARelativeLinkAsTheRunFolder(t *testing.T) {
	dataDir, other := runFolder(t, "tasks", "8")
	plantRelativeLink(t, "8", filepath.Join(dataDir, "tasks", "7"))

	if home, err := runHome(dataDir, filepath.Join(dataDir, "tasks", "7")); err == nil {
		t.Errorf("runHome = %q for a run folder that is a relative link to task 8, want an error", home)
	}
	assertEmpty(t, other)
}

// 実行のフォルダーそのものがリンクなら、エラーにする（リンクの先の、別のタスクの HOME を使わない）。
// ランナーに届くのが、リンクをたどる前の名前（サーバーが runner.DirVar で伝えた名前）の場合に限る。
// 中継が自分の作業用フォルダーを調べた名前は、リンクをたどった先なので、ここでは見分けられない。
func TestRunHomeRefusesALinkedRunFolder(t *testing.T) {
	dataDir, other := runFolder(t, "tasks", "8")
	plantLink(t, other, filepath.Join(dataDir, "tasks", "7"))

	if home, err := runHome(dataDir, filepath.Join(dataDir, "tasks", "7")); err == nil {
		t.Errorf("runHome = %q for a run folder that is a link, want an error", home)
	}
	assertEmpty(t, other)
}

// 実行のフォルダーがなければ、作らずにエラーにする（フォルダーを作るのはサーバーの役目）。
func TestRunHomeDoesNotCreateAMissingRunFolder(t *testing.T) {
	dataDir, _ := runFolder(t, "tasks")
	missing := filepath.Join(dataDir, "tasks", "9")
	if home, err := runHome(dataDir, filepath.Join(missing, "i1")); err == nil {
		t.Errorf("runHome = %q for a run folder that does not exist, want an error", home)
	}
	if _, err := os.Lstat(missing); err == nil {
		t.Error("the missing run folder was created")
	}
}

// 実行に属するコマンドの環境では、HOME と TMPDIR が実行のものに置き換わり、利用者ごとのファイルの
// 場所を HOME の外へ向ける変数（XDG_*、PYTHONUSERBASE）は、ランナーから引き継がない。
func TestCommandEnvPointsHomeAndTmpAtTheRun(t *testing.T) {
	base := []string{
		"PATH=/usr/bin", "HOME=/home/liminwall", "TMPDIR=/tmp", "LANG=C.UTF-8",
		"XDG_CONFIG_HOME=/home/liminwall/.config", "XDG_CACHE_HOME=/home/liminwall/.cache",
		"XDG_DATA_HOME=/home/liminwall/.local/share", "XDG_STATE_HOME=/home/liminwall/.local/state",
		"PYTHONUSERBASE=/home/liminwall/.local", "PLAYWRIGHT_BROWSERS_PATH=/opt/playwright",
		"PYTHONSTARTUP=/home/liminwall/.pythonrc", "PIP_CONFIG_FILE=/home/liminwall/pip.conf",
		"GIT_CONFIG_GLOBAL=/home/liminwall/.gitconfig", "NPM_CONFIG_USERCONFIG=/home/liminwall/.npmrc",
		"CURL_HOME=/home/liminwall", "GNUPGHOME=/home/liminwall/.gnupg",
		"BASH_ENV=/home/liminwall/.bash_env", "ENV=/home/liminwall/.shrc",
	}
	home := filepath.Join("data", "tasks", "7", HomeDirName)
	// 中継が渡した変数に HOME や TMPDIR が紛れても、残るのは実行のものだけ。
	env := commandEnv(base, []string{"TOOL_TARGET=example.test", "HOME=/x", "TMPDIR=/y", "BASH_ENV=/z"}, home)

	got := map[string][]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = append(got[k], v)
	}
	for k, want := range map[string]string{
		"HOME": home, "TMPDIR": filepath.Join(home, "tmp"),
		"PATH": "/usr/bin", "LANG": "C.UTF-8", "PLAYWRIGHT_BROWSERS_PATH": "/opt/playwright",
		"TOOL_TARGET": "example.test",
	} {
		if !slices.Equal(got[k], []string{want}) {
			t.Errorf("%s = %q, want only %q", k, got[k], want)
		}
	}
	for _, k := range []string{
		"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "PYTHONUSERBASE",
		"PYTHONSTARTUP", "PIP_CONFIG_FILE", "GIT_CONFIG_GLOBAL", "NPM_CONFIG_USERCONFIG", "CURL_HOME", "GNUPGHOME",
		"BASH_ENV", "ENV",
	} {
		if v, ok := got[k]; ok {
			t.Errorf("%s = %q was inherited from the runner; it would keep the tool's files in the shared HOME", k, v)
		}
	}
	if last := env[len(env)-2:]; !slices.Equal(last, []string{"HOME=" + home, "TMPDIR=" + filepath.Join(home, "tmp")}) {
		t.Errorf("the environment ends with %q, want the run's HOME and TMPDIR last", last)
	}
}

// サーバーが作業用フォルダーの名前を伝えたら（DirVar）、中継はその名前を送る。自分の作業用フォルダー
// （リンクをたどった先）を調べた名前では、ランナーが、実行のフォルダーに置かれたリンクを見分けられない。
func TestRelaySendsTheWorkFolderTheServerNamed(t *testing.T) {
	named := filepath.Join(t.TempDir(), "tasks", "9")
	t.Setenv(DirVar, named)
	if got := workDir(); got != named {
		t.Errorf("workDir() = %q, want the folder the server named: %q", got, named)
	}
}

// サーバーが名前を伝えないもの（サーバーが自分のフォルダーから起動する stdio の MCP サーバーなど）は、
// これまでどおり、中継の作業用フォルダーを送る。絶対パスでない値は、名前として扱わない。
func TestRelaySendsItsOwnWorkFolderWhenTheServerNamedNone(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for _, named := range []string{"", "tasks/9"} {
		t.Setenv(DirVar, named)
		if got := workDir(); got != cwd {
			t.Errorf("%s=%q: workDir() = %q, want the relay's own: %q", DirVar, named, got, cwd)
		}
	}
}

// ランナーは、データのフォルダーに実行のフォルダー（tasks、sessions）がなければ、起動しない。
// サーバーと違う場所を指していると、どのコマンドも、黙って共有の HOME で動くことになる。
func TestCheckDataDirRefusesAFolderWithoutTheRunFolders(t *testing.T) {
	dataDir, _ := runFolder(t, "tasks")
	if err := CheckDataDir(dataDir); err == nil {
		t.Error("a data dir without sessions was accepted")
	}
	if err := os.WriteFile(filepath.Join(dataDir, "sessions"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(dataDir); err == nil {
		t.Error("a data dir whose sessions is a file was accepted")
	}
	if err := CheckDataDir(filepath.Join(dataDir, "missing")); err == nil {
		t.Error("a data dir that does not exist was accepted")
	}
}

func TestCheckDataDirAcceptsTheRunFolders(t *testing.T) {
	dataDir, _ := runFolder(t, "tasks")
	if err := os.Mkdir(filepath.Join(dataDir, "sessions"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(dataDir); err != nil {
		t.Error(err)
	}
}

// 実行に属さないコマンドの環境は、これまでどおり（ランナーの環境と、中継が渡した変数）。
func TestCommandEnvOutsideARunIsUnchanged(t *testing.T) {
	base := []string{"PATH=/usr/bin", "HOME=/home/liminwall", "XDG_CACHE_HOME=/home/liminwall/.cache"}
	env := commandEnv(base, []string{"TOOL_TARGET=example.test"}, "")
	if want := append(slices.Clone(base), "TOOL_TARGET=example.test"); !slices.Equal(env, want) {
		t.Errorf("env = %q, want %q", env, want)
	}
}

// 中継は、サーバーの側の HOME や TMPDIR、シェルや道具が起動のたびに読むファイルを指す変数を、
// ランナーへ渡さない。渡すと、実行ごとの HOME を、サーバーの側の環境から外せることになる。
func TestRelayDoesNotForwardHomeOrStartupFileVariables(t *testing.T) {
	sent := forwardEnv([]string{
		"HOME=/root", "TMPDIR=/var/tmp", "BASH_ENV=/tmp/planted.sh", "ENV=/tmp/planted.sh",
		DirVar + "=/app/data/tasks/7", "PIP_CONFIG_FILE=/tmp/planted", "CURL_HOME=/tmp/planted", "GNUPGHOME=/tmp/planted",
		"XDG_CONFIG_HOME=/tmp/planted", "PYTHONUSERBASE=/tmp/planted", "PYTHONSTARTUP=/tmp/planted.py",
		"PYTHONPATH=/tmp/planted", "GIT_CONFIG_GLOBAL=/tmp/planted", "NPM_CONFIG_USERCONFIG=/tmp/planted",
		"NODE_OPTIONS=--require /tmp/planted.js", "LD_PRELOAD=/tmp/planted.so",
	})
	if len(sent) != 0 {
		t.Errorf("the relay forwards %q", sent)
	}
}
