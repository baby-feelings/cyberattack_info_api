import { Fragment } from 'react'
import { ScanSearch } from 'lucide-react'
import type { CodescanListResponse } from '../../api/client'
import { DateDividerRow } from '../shared/DateDividerRow'
import { ReloadButton } from '../shared/ReloadButton'
import { SegmentedControl } from '../shared/SegmentedControl'
import { isNewDay } from '../shared/dateDay'
import { CodescanRow } from './CodescanRow'
import { CODESCAN_TEXT as T, RESOLVED_OPTIONS, TH } from './codescanPanelConfig'

// タイトルと再読み込み
export function CodescanHeader({ busy, onReload }: { busy: boolean; onReload: () => void }) {
  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <ScanSearch size={16} className="text-ink-muted" />
          <span className="text-sm font-semibold text-ink-muted">{T.title}</span>
        </div>
        <ReloadButton onReload={onReload} busy={busy} label={T.reload} />
      </div>
    </div>
  )
}

// 解決状態の絞り込み（未解決・解決済み・全件）
export function ResolvedFilter({
  resolved, onChange,
}: { resolved: boolean | null; onChange: (value: boolean | null) => void }) {
  return (
    <SegmentedControl
      groupLabel={T.resolvedGroup} caption={T.resolvedLabel} tone="alert"
      options={RESOLVED_OPTIONS} value={resolved} onChange={onChange}
    />
  )
}

// コード脆弱性の表。アプリを1つ選んでいるときは、リポジトリの列を出さない
export function CodescanTable({
  result, selectedRepo, authToken, onExceptionChanged,
}: {
  result: CodescanListResponse
  selectedRepo: string | null
  authToken?: string
  onExceptionChanged: () => void
}) {
  return (
    <div className="overflow-x-auto -mx-1 px-1">
      <table aria-label={T.tableLabel} className="w-full text-sm min-w-[560px]">
        <thead>
          <tr className="border-b border-line">
            <th className={`${TH} w-20`}>{T.columns.severity}</th>
            <th className={`${TH} w-16`}>{T.columns.cvss}</th>
            {!selectedRepo && <th className={`${TH} w-40`}>{T.columns.repo}</th>}
            <th className={TH}>{T.columns.file}</th>
            <th className={TH}>{T.columns.rule}</th>
            <th className={`${TH} w-24`}>{T.columns.detected}</th>
            <th className="w-5" />
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">
          {result.data.map((item, i) => (
            <Fragment key={`${item.repo_full_name}-${item.file_path}-${item.rule_id}-${item.line_start}-${i}`}>
              {/* 一覧は検知日の新しい順（API 側の並び）。検知日ごとに区切る */}
              {isNewDay(result.data[i - 1]?.detected_at, item.detected_at) && (
                <DateDividerRow date={item.detected_at} colSpan={selectedRepo ? 6 : 7} />
              )}
              <CodescanRow
                item={item}
                showRepo={!selectedRepo}
                authToken={authToken}
                onExceptionChanged={onExceptionChanged}
              />
            </Fragment>
          ))}
        </tbody>
      </table>
    </div>
  )
}
