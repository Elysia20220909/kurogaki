// 初回設定のパスワードの最小の長さ。サーバー（server/auth.go の passwordMinChars）と同じ値で、
// 同じくコードポイント（Go のルーン）で数える。String.prototype.length は UTF-16 の単位を数えるので、
// 「😀😀😀😀」を 8 文字と数えてしまい、サーバーが断るパスワードを通す。
export const PASSWORD_MIN_CHARS = 8;

export function passwordTooShort(password: string): boolean {
  return [...password].length < PASSWORD_MIN_CHARS;
}
