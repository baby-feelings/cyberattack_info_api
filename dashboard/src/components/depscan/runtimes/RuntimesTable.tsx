import type { RepoRuntimeOut } from '../../../api/client'
import { StatusBadge } from '../../shared/StatusBadge'
import { RUNTIMES_TEXT as T, STATE_BADGE, TH } from './runtimesConfig'
import { EolCell } from './RuntimesSections'

// 言語・実行環境の一覧。アプリを選んでいるときは、アプリ列を出さない
export function RuntimesTable({ items, showRepo }: { items: RepoRuntimeOut[]; showRepo: boolean }) {
  return (
    <div className="overflow-x-auto -mx-1 px-1">
      <table aria-label={T.tableLabel} className="w-full text-sm min-w-[760px]">
        <thead>
          <tr className="border-b border-line">
            {showRepo && <th className={`${TH} w-48`}>{T.columns.app}</th>}
            <th className={`${TH} w-24`}>{T.columns.runtime}</th>
            <th className={`${TH} w-28`}>{T.columns.version}</th>
            <th className={`${TH} w-36`}>{T.columns.state}</th>
            <th className={`${TH} w-28`}>{T.columns.recommended}</th>
            <th className={`${TH} w-44`}>{T.columns.eol}</th>
            <th className={TH}>{T.columns.source}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">
          {items.map(item => (
            <tr key={`${item.repo_full_name}-${item.runtime}-${item.cycle}-${item.source_path}`}>
              {showRepo && (
                <td className="py-2.5 pr-3">
                  <p className="text-ink text-xs truncate max-w-[200px]">{item.repo_full_name}</p>
                </td>
              )}
              <td className="py-2.5 pr-3 text-xs text-ink">{item.runtime_label}</td>
              <td className="py-2.5 pr-3 text-xs text-ink tabular-nums">
                {item.cycle}
                {!item.pinned && <span className="text-ink-muted">{' 以上'}</span>}
                {item.latest_version && (
                  <p className="text-[10px] text-ink-muted">最新 {item.latest_version}</p>
                )}
              </td>
              <td className="py-2.5 pr-3"><StatusBadge badge={STATE_BADGE[item.state]} /></td>
              <td className="py-2.5 pr-3 text-xs text-ink tabular-nums">
                {item.recommended_cycle ?? <span className="text-ink-muted">—</span>}
              </td>
              <td className="py-2.5 pr-3 text-xs text-ink-muted"><EolCell item={item} /></td>
              <td className="py-2.5 text-xs text-ink-muted break-all">{item.source_path}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
