package agent

import (
	actool "github.com/Autumn-27/norma/tool"

	"github.com/Elysia20220909/liminwall/internal/ai/filetools"
	"github.com/Elysia20220909/liminwall/internal/containment/guard"
)

// fileScope は、ファイルの道具が開ける根である。guard の判定と同じ根（guard.FileScope）にする。
// 差し替えるのはテストだけ（filetools_test.go。guard の範囲は、いったん設定すると外せないため）。
var fileScope filetools.Scope = guard.FileScope

// defaultTools は、norma の DefaultTools と同じ道具を同じ順に並べる。ファイルの道具（Read・
// Write・Edit・MultiEdit・LS・Glob・Grep）だけは、guard の判定と同じ根の中でだけ開く写し
// （filetools）に置き換える。norma の版は名前で開き直すので、判定のあとにリンクへ差し替えられると、
// 範囲の外に届く（#201）。norma の Grep は、根の中のリンクもたどっていた（#230）。
func defaultTools() []actool.CoreTool {
	scope := fileScope
	return []actool.CoreTool{
		filetools.NewRead(scope), filetools.NewWrite(scope), filetools.NewEdit(scope),
		filetools.NewMultiEdit(scope), filetools.NewLS(scope),
		filetools.NewGlob(scope), filetools.NewGrep(scope), actool.NewBash(), actool.NewSleep(),
	}
}
