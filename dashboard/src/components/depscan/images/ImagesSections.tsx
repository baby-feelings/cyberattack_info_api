import { ExternalLink } from 'lucide-react'
import type { RepoImageOut } from '../../../api/client'
import { safeHttpUrl } from '../../shared/safeUrl'
import { StatusBadge } from '../../shared/StatusBadge'
import { IMAGES_TEXT as T, IMAGE_STATE_BADGE, RUNNING_STATE_BADGE } from './imagesConfig'
import { TH } from '../runtimes/runtimesConfig'
import type { ImageRepoStat } from './useImages'

// 左のアプリ一覧に出すバッジ。対応が必要な数を目立たせ、無いアプリは使っている数を薄く出す
export function ImageRepoBadge({ stat }: { stat: ImageRepoStat }) {
  if (stat.needsAction === 0) {
    return <span className="text-ink-muted tabular-nums" title={T.badgeTotal}>{stat.total}</span>
  }
  return (
    <span
      className="px-1.5 rounded-full bg-sev-high/15 text-sev-high font-semibold tabular-nums"
      title={T.badgeNeedsAction}
    >
      {stat.needsAction}
    </span>
  )
}

const None = () => <span className="text-ink-muted">{T.none}</span>

// サーバーで稼働中の版との比較。報告の対象でなければ「対象外」
function RunningStatus({ item }: { item: RepoImageOut }) {
  if (!item.running_state) {
    return <span className="text-ink-muted whitespace-nowrap" title={T.notComparedReason}>{T.notCompared}</span>
  }
  const badge = RUNNING_STATE_BADGE[item.running_state]
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <StatusBadge badge={badge} />
      {badge.showsTag && <span className="text-xs text-ink tabular-nums">{item.running_tag}</span>}
    </span>
  )
}

// 勧める版。リリースの URL は外部データのため、http(s) のときだけリンクにする
function RecommendedVersion({ item }: { item: RepoImageOut }) {
  if (!item.recommended_version) return <None />
  const href = safeHttpUrl(item.release_url)
  if (!href) return <>{item.recommended_version}</>
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-accent">
      {item.recommended_version}
      <ExternalLink size={9} />
    </a>
  )
}

// イメージの一覧。アプリを選んでいるときは、アプリ列を出さない
export function ImagesTable({ items, showRepo }: { items: RepoImageOut[]; showRepo: boolean }) {
  return (
    <div className="overflow-x-auto -mx-1 px-1">
      <table aria-label={T.tableLabel} className="w-full text-sm min-w-[880px]">
        <thead>
          <tr className="border-b border-line">
            {showRepo && <th className={`${TH} w-48`}>{T.columns.app}</th>}
            <th className={TH}>{T.columns.image}</th>
            <th className={`${TH} w-28`}>{T.columns.tag}</th>
            <th className={`${TH} w-32`}>{T.columns.state}</th>
            <th className={`${TH} w-28`}>{T.columns.running}</th>
            <th className={`${TH} w-24`}>{T.columns.recommended}</th>
            <th className={`${TH} w-28`}>{T.columns.cves}</th>
            <th className={TH}>{T.columns.source}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">
          {items.map((item) => (
            <tr key={`${item.repo_full_name}-${item.source_path}-${item.image}-${item.tag}`}>
              {showRepo && (
                <td className="py-2.5 pr-3">
                  <p className="text-ink text-xs truncate max-w-[200px]">{item.repo_full_name}</p>
                </td>
              )}
              <td className="py-2.5 pr-3 text-xs text-ink whitespace-nowrap">{item.image}</td>
              <td className="py-2.5 pr-3 text-xs text-ink tabular-nums whitespace-nowrap">{item.tag}</td>
              <td className="py-2.5 pr-3"><StatusBadge badge={IMAGE_STATE_BADGE[item.state]} /></td>
              <td className="py-2.5 pr-3 text-xs"><RunningStatus item={item} /></td>
              <td className="py-2.5 pr-3 text-xs text-ink tabular-nums"><RecommendedVersion item={item} /></td>
              <td className="py-2.5 pr-3 text-xs text-ink tabular-nums">
                {item.cve_ids.length === 0
                  ? <None />
                  : <span title={item.cve_ids.join(', ')}>{T.cveCount(item.cve_ids.length)}</span>}
              </td>
              <td className="py-2.5 text-xs text-ink-muted whitespace-nowrap">{item.source_path}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
