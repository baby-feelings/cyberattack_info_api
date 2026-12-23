import { Fragment } from 'react'
import { Shield } from 'lucide-react'
import type { OsvListResponse, OsvStatsResponse } from '../../api/client'
import { DateDividerRow } from '../shared/DateDividerRow'
import { ReloadButton } from '../shared/ReloadButton'
import { isNewDay } from '../shared/dateDay'
import { OsvRow } from './OsvRow'
import { SEVERITY_CLS } from '../shared/severityStyle'
import { ECOSYSTEMS, OSV_TEXT as T, TH } from './osvPanelConfig'

// タイトルと再読み込み
export function OsvHeader({
  period, busy, onReload,
}: { period: number; busy: boolean; onReload: () => void }) {
  return (
    <div className="flex items-center justify-between">
      <div className="flex items-center gap-2">
        <Shield size={16} className="text-ink-muted" />
        <span className="text-sm font-semibold text-ink-muted">{T.title(period)}</span>
      </div>
      <ReloadButton onReload={onReload} busy={busy} label={T.reload} />
    </div>
  )
}

// エコシステムの絞り込み（エコシステム別の件数つき）
export function EcosystemFilter({
  ecosystem, stats, onSelect,
}: { ecosystem: string | null; stats: OsvStatsResponse | null; onSelect: (eco: string) => void }) {
  return (
    <div role="group" aria-label={T.ecosystemGroup} className="flex flex-wrap gap-1.5">
      {ECOSYSTEMS.map(eco => {
        const active = (eco === 'ALL' && ecosystem === null) || eco === ecosystem
        return (
          <button
            key={eco}
            onClick={() => onSelect(eco)}
            aria-pressed={active}
            className={`px-2.5 py-1 rounded-ui text-xs font-medium transition-colors ${
              active
                ? 'bg-accent text-canvas shadow'
                : 'bg-line text-ink-muted hover:text-ink hover:bg-line'
            }`}
          >
            {eco}
            {/* エコシステム別件数を表示 */}
            {eco !== 'ALL' && stats && (
              <span className="ml-1 opacity-60">
                {stats.ecosystems.find(e => e.ecosystem === eco)?.count ?? 0}
              </span>
            )}
          </button>
        )
      })}
    </div>
  )
}

// OSV 脆弱性の表
export function OsvTable({ result, sortBy }: { result: OsvListResponse; sortBy: string }) {
  return (
    <div className="overflow-x-auto -mx-1 px-1">
      <table aria-label={T.tableLabel} className="w-full text-sm min-w-[700px]">
        <thead>
          <tr className="border-b border-line">
            <th className={`${TH} w-20`}>{T.columns.severity}</th>
            <th className={`${TH} w-44`}>{T.columns.osvId}</th>
            <th className={`${TH} w-24`}>{T.columns.ecosystem}</th>
            <th className={`${TH} w-36`}>{T.columns.package}</th>
            <th className={TH}>{T.columns.summary}</th>
            <th className={`${TH} w-24`}>{T.columns.modified}</th>
            <th className="w-5" />
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">
          {result.data.map((item, i) => (
            <Fragment key={`${item.osv_id}-${item.ecosystem}-${item.package_name}-${i}`}>
              {/* 更新日順のときだけ、更新日ごとに区切る（CVSS 順では日付が混ざるため出さない） */}
              {sortBy === 'modified' && isNewDay(result.data[i - 1]?.modified, item.modified) && (
                <DateDividerRow date={item.modified} colSpan={7} />
              )}
              <OsvRow item={item} severityClassMap={SEVERITY_CLS} />
            </Fragment>
          ))}
        </tbody>
      </table>
    </div>
  )
}
