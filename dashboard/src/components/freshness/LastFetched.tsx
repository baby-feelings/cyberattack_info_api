import type { CrawlerLogOut } from '../../api/crawlerLogs'
import { formatAbsolute, formatRelative } from './freshness'
import { FRESHNESS_STYLE, FRESHNESS_TEXT, type FetchedCrawlerType } from './freshnessConfig'
import { useCrawlFreshness } from './useCrawlFreshness'

// 実行の内訳（新規・更新の件数）。どちらも 0 のときは「変化なし」
function runSummary(log: CrawlerLogOut): string {
  const parts = [
    log.inserted > 0 ? FRESHNESS_TEXT.inserted(log.inserted) : null,
    log.updated > 0 ? FRESHNESS_TEXT.updated(log.updated) : null,
  ].filter((part): part is string => part !== null)
  return parts.length > 0 ? parts.join('・') : FRESHNESS_TEXT.noChange
}

// 失敗したときの補足。最後に成功した時刻を示す。読んだ履歴に成功が無ければ（初回の実行が失敗したときなど）、最後に実行した時刻を示す
function failureDetail(latest: CrawlerLogOut, lastSuccess: CrawlerLogOut | null, now: Date): string {
  const run = lastSuccess ?? latest
  const label = lastSuccess ? FRESHNESS_TEXT.lastSuccess : FRESHNESS_TEXT.lastRun
  const when = `${label} ${formatRelative(run.finished_at, now)}（${formatAbsolute(run.finished_at)}）`
  return lastSuccess ? when : `${when} · ${FRESHNESS_TEXT.neverSucceeded}`
}

// タブの見出しに添える「最終取得」。データを最後に取得した時刻と、遅れ・失敗を示す。
// 状態は点の色だけでなく文言でも示す（色の違いが分からなくても読み取れるようにする）。
export function LastFetched({ crawlerType }: { crawlerType: FetchedCrawlerType }) {
  const { state, latest, lastSuccess, now } = useCrawlFreshness(crawlerType)
  const style = FRESHNESS_STYLE[state]

  // 1行目: 状態と相対時間。2行目: 正確な日時と、実行の内訳
  let headline: string
  let detail: string | null = null
  // 見出しの日時の元になる実行
  let shownRun: CrawlerLogOut | null = null
  if (state === 'failed' && latest) {
    headline = FRESHNESS_TEXT.failed
    detail = failureDetail(latest, lastSuccess, now)
    shownRun = latest
  } else if (state === 'unknown' || !lastSuccess) {
    headline = FRESHNESS_TEXT.unknown
  } else {
    shownRun = lastSuccess
    headline = `${FRESHNESS_TEXT.label} ${formatRelative(lastSuccess.finished_at, now)}`
    detail = `${formatAbsolute(lastSuccess.finished_at)} · ${runSummary(lastSuccess)}`
    if (state === 'stale') headline = `${headline}（${FRESHNESS_TEXT.stale}）`
  }

  return (
    <div
      data-testid="last-fetched"
      data-state={state}
      className="flex items-start gap-2 sm:ml-auto sm:text-right"
    >
      <span aria-hidden="true" className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${style.dot}`} />
      <div className="leading-tight">
        <p className={`text-sm font-medium ${style.text}`}>
          {shownRun ? <time dateTime={shownRun.finished_at}>{headline}</time> : headline}
        </p>
        {detail && <p className="mt-0.5 text-xs tabular-nums text-ink-muted">{detail}</p>}
      </div>
    </div>
  )
}
