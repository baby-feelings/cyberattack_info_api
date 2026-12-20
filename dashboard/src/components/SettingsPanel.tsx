import { useEffect, useState } from 'react'
import { Bell, X } from 'lucide-react'
import { useGithubSession } from '../hooks/useGithubSession'
import {
  deleteNotificationSettings, fetchNotificationSettings, putNotificationSettings,
} from '../api/auth'
import { githubLoginUrl } from '../api/client'
import { UnauthorizedError } from '../api/shared'
import { McpTokenSection } from './McpTokenSection'
import { OAuthConnectionsSection } from './OAuthConnectionsSection'

// 設定画面（Issue #227）: ログイン中ユーザー自身のSlack Webhook通知を登録・解除する。
// DEPSCAN/CODESCANと同じGitHubログインセッション（useGithubSession）を共有するため、
// どのタブでログインしていてもここで設定できる。
export function SettingsPanel({ onClose }: { onClose: () => void }) {
  const { session, checked, handleLogoutClick } = useGithubSession()

  return (
    <div
      data-testid="settings-backdrop"
      className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm flex items-start justify-center p-4 sm:p-8 overflow-y-auto"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="settings-title"
        className="w-full max-w-lg mt-8 sm:mt-16 rounded-ui border border-line bg-surface p-6 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between mb-5">
          <div className="flex items-center gap-2">
            <Bell size={18} className="text-accent" />
            <h2 id="settings-title" className="text-base font-semibold text-ink">設定</h2>
          </div>
          <button
            onClick={onClose}
            className="text-ink-muted hover:text-ink transition-colors p-1 rounded-ui"
            aria-label="閉じる"
          >
            <X size={18} />
          </button>
        </div>

        {!checked ? (
          <p className="text-sm text-ink-muted">確認中...</p>
        ) : !session ? (
          <div className="space-y-3">
            <p className="text-sm text-ink-muted">
              Slack通知の登録にはGitHubアカウントでのログインが必要です。
            </p>
            <a
              href={githubLoginUrl()}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-ui bg-accent hover:bg-accent/85 text-canvas text-sm font-medium transition-colors"
            >
              GitHubでログイン
            </a>
          </div>
        ) : (
          <div className="space-y-6">
            <NotificationSettingsForm authToken={session.token} username={session.username} />
            {/* 推奨の接続方法（OAuth）を先に、OAuth 非対応のクライアント向けのトークンを後に置く */}
            <OAuthConnectionsSection authToken={session.token} />
            <div className="pt-5 border-t border-line">
              <McpTokenSection authToken={session.token} />
            </div>
          </div>
        )}

        {session && (
          <div className="mt-6 pt-4 border-t border-line flex items-center justify-between">
            <span className="text-xs text-ink-muted">{session.username} でログイン中</span>
            <button
              onClick={handleLogoutClick}
              className="text-xs text-ink-muted hover:text-sev-alert transition-colors"
            >
              ログアウト
            </button>
          </div>
        )}
      </div>
    </div>
  )
}

function NotificationSettingsForm({ authToken, username }: { authToken: string; username: string }) {
  const [webhookUrl, setWebhookUrl] = useState('')
  const [registeredUrl, setRegisteredUrl] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  useEffect(() => {
    let cancelled = false
    fetchNotificationSettings(authToken)
      .then((res) => {
        if (cancelled) return
        setRegisteredUrl(res.slack_webhook_url)
        if (res.slack_webhook_url) setWebhookUrl(res.slack_webhook_url)
      })
      .catch((err) => {
        if (!cancelled && !(err instanceof UnauthorizedError)) {
          setError('通知設定の取得に失敗しました')
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => { cancelled = true }
  }, [authToken])

  async function handleSave() {
    setSaving(true)
    setError(null)
    setSaved(false)
    try {
      const res = await putNotificationSettings(authToken, webhookUrl.trim())
      setRegisteredUrl(res.slack_webhook_url)
      setSaved(true)
    } catch (err) {
      setError(err instanceof Error ? err.message : '登録に失敗しました')
    } finally {
      setSaving(false)
    }
  }

  async function handleUnregister() {
    setSaving(true)
    setError(null)
    setSaved(false)
    try {
      await deleteNotificationSettings(authToken)
      setRegisteredUrl(null)
      setWebhookUrl('')
    } catch {
      setError('登録解除に失敗しました')
    } finally {
      setSaving(false)
    }
  }

  if (loading) return <p className="text-sm text-ink-muted">読み込み中...</p>

  return (
    <div className="space-y-4">
      <div>
        <h3 className="text-sm font-medium text-ink mb-1">Slack通知</h3>
        <p className="text-xs text-ink-muted leading-relaxed">
          {username} さん自身のGitHubリポジトリに対するDEPSCAN・CODESCAN・DEPSOPSの
          検知結果を、登録したSlack Webhookへ通知します（悪意あるパッケージは、
          緊急の通知として先に届きます）。加えて、KEV・OSVの最新脅威情報も通知されます。
        </p>
      </div>

      <div>
        <label className="block text-xs text-ink-muted mb-1.5" htmlFor="slack-webhook-url">
          Slack Incoming Webhook URL
        </label>
        <input
          id="slack-webhook-url"
          type="url"
          placeholder="https://hooks.slack.com/services/..."
          value={webhookUrl}
          onChange={(e) => setWebhookUrl(e.target.value)}
          className="w-full px-3 py-2 rounded-ui bg-line border border-line text-sm text-ink placeholder:text-ink-muted focus:outline-none focus:border-accent"
        />
      </div>

      {error && <p className="text-xs text-sev-alert">{error}</p>}
      {saved && !error && (
        <p className="text-xs text-accent">テスト送信に成功し、登録しました。</p>
      )}

      <div className="flex items-center gap-2">
        <button
          onClick={handleSave}
          disabled={saving || !webhookUrl.trim()}
          className="px-4 py-2 rounded-ui bg-accent hover:bg-accent/85 disabled:opacity-40 disabled:cursor-not-allowed text-canvas text-sm font-medium transition-colors"
        >
          {saving ? '送信中...' : 'テスト送信して保存'}
        </button>
        {registeredUrl && (
          <button
            onClick={handleUnregister}
            disabled={saving}
            className="px-4 py-2 rounded-ui border border-line hover:border-sev-alert/50 hover:text-sev-alert disabled:opacity-40 text-ink-muted text-sm font-medium transition-colors"
          >
            登録解除
          </button>
        )}
      </div>
    </div>
  )
}
