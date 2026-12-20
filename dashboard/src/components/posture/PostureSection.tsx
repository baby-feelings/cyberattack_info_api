import { useId, type ReactNode } from 'react'
import { githubLoginUrl } from '../../api/client'
import { LastFetched } from '../freshness/LastFetched'
import { ReloadButton } from '../shared/ReloadButton'
import type { FetchedCrawlerType } from '../freshness/freshnessConfig'
import { POSTURE_TEXT } from './postureConfig'
import type { Source } from './usePostureData'
import { PromptHeading } from '../shared/PromptHeading'

// 態勢タブの1つのセクションの枠。見出し・最終取得・読み込み中・失敗（原因と再試行）を、ここで1か所に持つ。
// 本体は、取得できたときだけ、`children(値)` で描く。
export function PostureSection<T>({ title, crawlerType, source, onRetry, children }: {
  title: string
  // 「最終取得」に使う、クローラーの種別
  crawlerType: FetchedCrawlerType
  source: Source<T>
  onRetry: () => void
  children: (value: T) => ReactNode
}) {
  const headingId = useId()
  return (
    <section aria-labelledby={headingId} className="rounded-ui border border-line bg-surface p-4 flex flex-col gap-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <PromptHeading id={headingId} className="text-sm">{title}</PromptHeading>
        <div className="flex items-center gap-2">
          <LastFetched crawlerType={crawlerType} />
          <ReloadButton onReload={onRetry} busy={source.status === 'loading'} label={`${title}を再読み込み`} />
        </div>
      </div>

      {source.status === 'loading' && (
        <div role="status" aria-label={POSTURE_TEXT.loading} className="h-24 rounded-ui bg-line/60 animate-pulse" />
      )}

      {source.status === 'error' && (
        // 詳細（API のパスなど）は、画面に出さず、ホバーで読めるよう title に置く
        <div role="alert" title={source.message} className="flex flex-wrap items-center gap-3 rounded-ui border border-sev-alert/40 bg-sev-alert/40 px-3 py-2 text-sm text-sev-alert">
          {source.unauthorized ? (
            // セッションが無効・期限切れ: 同じトークンでの再試行は、必ず失敗するため、再ログインを案内する
            <>
              <span>{POSTURE_TEXT.sessionExpired}</span>
              <a
                href={githubLoginUrl()}
                className="px-2.5 py-1 rounded-ui bg-line hover:bg-line text-ink text-xs font-medium transition-colors"
              >
                {POSTURE_TEXT.relogin}
              </a>
            </>
          ) : (
            <>
              <span>{POSTURE_TEXT.loadFailed}</span>
              <button
                onClick={onRetry}
                className="px-2.5 py-1 rounded-ui bg-line hover:bg-line text-ink text-xs font-medium transition-colors"
              >
                {POSTURE_TEXT.retry}
              </button>
            </>
          )}
        </div>
      )}

      {source.status === 'ready' && children(source.value)}
    </section>
  )
}
