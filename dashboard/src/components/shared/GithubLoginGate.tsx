import type { ReactNode } from 'react'
import { LogIn, LogOut } from 'lucide-react'
import { GithubMark } from './GithubMark'
import { githubLoginUrl } from '../../api/client'
import { useGithubSession, type GithubSession } from '../../hooks/useGithubSession'

// GitHub ログインのゲート（共通部品）。未ログインならログインの案内、ログイン済みなら本体を描く。
//
// セッション管理は、DEPSCAN・CODESCAN と共通の `useGithubSession` を使い、localStorage のキーも共有する
// （どのタブでログインしても、すべて閲覧できる）。DEPSCAN・CODESCAN のゲートは、同じ作りの重複が
// 既にあり、そちらは、この部品への置き換えを後続とする（今回は、新しいタブだけが使う）。
// 本体へ渡す操作。logout は、確認なしでログアウト扱いにする（セッション失効のとき用）。参照は安定している
export interface GateControls {
  logout: () => void
}

export function GithubLoginGate({ description, preview, children }: {
  // 未ログイン時に、ログインで何が見られるようになるかの説明
  description: string
  // 未ログイン時に、案内の下へ出す見本（任意。画面が空にならないようにする）
  preview?: ReactNode
  // ログイン済みのときに描く本体。セッション（トークン）と、ログアウトの操作（セッション失効時に呼ぶ）を受け取る
  children: (session: GithubSession, controls: GateControls) => ReactNode
}) {
  const { session, checked, handleLogout, handleLogoutClick } = useGithubSession()

  if (!checked) return null

  if (!session) {
    return (
      <div className="flex flex-col gap-6">
        <div className="rounded-ui border border-line bg-surface p-10 shadow-lg flex flex-col items-center gap-4 text-center">
          <LogIn size={32} className="text-ink-muted" />
          <div>
            <p className="text-base font-semibold text-ink">GitHubアカウントでログインしてください</p>
            <p className="text-sm text-ink-muted mt-1">{description}</p>
          </div>
          {/* 唯一の行動ボタン。画面の主役にするため、色を付け、GitHub のロゴを添える */}
          <a
            href={githubLoginUrl()}
            className="flex items-center gap-2 px-6 py-3 rounded-ui bg-accent hover:bg-accent/85 text-base font-semibold text-canvas shadow-lg shadow-accent/40 transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
          >
            <GithubMark size={20} />
            GitHubでログイン
          </a>
        </div>
        {preview}
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center justify-between text-xs text-ink-muted">
        <span>
          ログイン中: <span className="text-ink font-medium">{session.username}</span>
        </span>
        <button
          onClick={handleLogoutClick}
          className="flex items-center gap-1 text-ink-muted hover:text-ink transition-colors"
        >
          <LogOut size={12} />
          ログアウト
        </button>
      </div>

      {children(session, { logout: handleLogout })}
    </div>
  )
}
