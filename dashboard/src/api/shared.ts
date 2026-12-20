// API クライアント共通部分: BASE_URL・認証ヘッダー付与・共通型・共通エラー型。
// KEV/OSV/DEPSCAN/DEPSOPS の各ドメインモジュール（kev.ts 等）から利用する。

// API の向き先。環境変数（VITE_API_BASE_URL）で決める。
// - 開発（vite dev）・単体テストで未設定なら、ローカルの API
// - 本番ビルドで未設定なら、どこにも接続しない（以前は、移行済みの旧サーバーへ静かに
//   接続していた）。設定漏れに気づけるよう、コンソールにエラーを出す
function resolveBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL
  if (configured) return configured
  if (!import.meta.env.PROD) return 'http://localhost:8000'
  console.error('VITE_API_BASE_URL が設定されていません。API に接続できません。')
  return ''
}
export const BASE_URL = resolveBaseUrl()

// 一覧 API の1ページあたりの既定の件数（各ドメインの API クライアントが共通で使う）
export const DEFAULT_PER_PAGE = 50
// このダッシュボードはブラウザに配信される公開資産のため、/admin/* も保護する
// 管理者用キーではなく、公開情報の読み取り専用エンドポイント（KEV/OSV と crawler-logs。
// crawler-logs のエラー文は伏せられる）にしか通用しない PUBLIC_API_KEY を埋め込む
// （バックエンド側は require_public_api_key で受理）。
// リポジトリ名などを返す API（DEPSCAN・CODESCAN・DEPSOPS・資産など）には通用しない（Issue #737）。
// これらは、GitHub ログインのセッショントークン（authToken）で呼ぶ。
export const API_KEY = import.meta.env.VITE_PUBLIC_API_KEY || ''

// GitHub ログインのセッションを、localStorage に保存するキー名。DEPSCAN 導入時から変更しない
// （DEPSCAN/CODESCAN など、どのタブでログインしても共有される。Issue #219）
export const STORAGE_TOKEN_KEY = 'depscan_session_token'
export const STORAGE_USER_KEY = 'depscan_session_user'

// 保存済みのセッショントークン（ログインしていない・localStorage が使えないときは null）。
// 「最終取得」の表示のように、画面の部品がトークンを受け取らずに API を呼ぶ場面で使う
export function readStoredSessionToken(): string | null {
  try {
    return localStorage.getItem(STORAGE_TOKEN_KEY)
  } catch {
    return null
  }
}

// セッショントークンが無効・期限切れの場合（401）を、それ以外のエラー
// （ネットワーク瞬断・サーバー一時エラー等）と区別するための専用エラー型。
// 呼び出し側は Unauthorized のみをログアウトのトリガーとして扱うべきで、
// それ以外の一時的なエラーでユーザーを毎回ログアウトさせてはならない。
export class UnauthorizedError extends Error {}

// authToken 指定時は X-API-KEY の代わりに、GitHub ログインのセッションJWTを
// Authorization: Bearer ヘッダーで送る（DEPSCAN のログインユーザー向けエンドポイント用。
// サーバー側で本人所有リポジトリに強制的に絞り込まれる）。
//
// クロスサイトCookie（バックエンドがRender・フロントエンドがVercelで異なるドメイン）は
// SafariのITP（Intelligent Tracking Prevention）により既定でブロックされ、iOSのPWAを
// 含むSafari系ブラウザでログインできない不具合が実際に発生したため、Bearerトークンを
// クライアント側（localStorage）で保持する方式にしている。
// 運用状態（Issue: 運用中と運用停止中を分けて見る）。バックエンドの `operating` パラメータと同じ値。
// active=運用中 / inactive=運用停止中 / all=すべて。DEPSCAN・DEPSOPS・CODESCAN の一覧・統計で共通
export type OperatingStatus = 'active' | 'inactive' | 'all'

// `operating` を付けた URL のクエリ文字列を返す（all は付けない＝従来どおり全件）
export function withOperating(path: string, operating?: OperatingStatus): string {
  if (!operating || operating === 'all') return path
  return `${path}${path.includes('?') ? '&' : '?'}operating=${operating}`
}

export async function apiFetch<T>(path: string, authToken?: string): Promise<T> {
  const headers: Record<string, string> = authToken
    ? { Authorization: `Bearer ${authToken}` }
    : { 'X-API-KEY': API_KEY }
  const res = await fetch(`${BASE_URL}${path}`, { headers })
  if (authToken && res.status === 401) {
    throw new UnauthorizedError('Session token is invalid or expired')
  }
  if (!res.ok) throw new Error(`API error ${res.status}: ${path}`)
  return res.json() as Promise<T>
}

// KEV/OSV 共通の月別統計エントリ
export interface MonthlyStat {
  year_month: string
  count: number
}
