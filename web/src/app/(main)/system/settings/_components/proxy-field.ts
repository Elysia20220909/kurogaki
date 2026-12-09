// 設定画面の出口プロキシの欄（検索用・グローバル）の値の扱い（RFC 0006 第 3 段階）。
//
// サーバーは、プロキシの URL をパスワードだけ伏せて返す（例: http://user:__masked__@host:3128）。
// 欄にはそれをそのまま入れ、保存では欄の値をそのまま送る。伏せ字のまま送り返すと、
// サーバーは宛先が同じときだけ保存済みのパスワードを使う。宛先を変えたときは、
// パスワードも入力し直さない限りサーバーが断る（400 と理由）。
//
// 保存済みのプロキシを復号できないとき、サーバーは空の値と印（*_proxy_unreadable）を返す。
// そのプロキシは使われず、直接接続にもならない。欄は空で開き、その旨を出す。

/** サーバーが伏せたパスワードの印。notify の伏せ字と同じ。 */
const MASKED_PASSWORD = ":__masked__@";

export type ProxyStatus = "configured" | "notConfigured" | "unreadable";

export type ProxyField = {
  /** 欄に入れる値。伏せ字を含むときも、そのまま入れる。 */
  input: string;
  /** 保存済みのプロキシを復号できない。 */
  unreadable: boolean;
  /** パスワードが伏せてある（そのまま保存すると、保存済みのパスワードを使う）。 */
  passwordMasked: boolean;
};

export function proxyFieldFromSettings(value: string | undefined, unreadable: boolean | undefined): ProxyField {
  const input = value ?? "";
  return { input, unreadable: !!unreadable, passwordMasked: input.includes(MASKED_PASSWORD) };
}

/** 保存で送る値。伏せ字は消さずに送り返す。空なら直接接続にする。 */
export function proxyForSave(input: string): string {
  return input.trim();
}

/** 欄の下に出す状態。復号できないプロキシは、空でも「直接接続」とは出さない。 */
export function proxyStatus(input: string, unreadable: boolean): ProxyStatus {
  if (input.trim()) return "configured";
  return unreadable ? "unreadable" : "notConfigured";
}
