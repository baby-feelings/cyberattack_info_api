import { Fragment } from 'react'
import { SCREEN_FETCH_SOURCE } from '../freshness/freshnessConfig'
import type { AuditMatrix } from './model/AuditMatrix'
import { AuditCheckCell } from './AuditCheckCell'
import { AuditCheckDetail } from './AuditCheckDetail'
import { POSTURE_TEXT } from './postureConfig'
import { PostureSection } from './PostureSection'
import { useAuditMatrixView } from './useAuditMatrixView'
import type { Source } from './usePostureData'

// 「リポジトリ × 点検項目」の表。設定の抜けを、リポジトリをまたいで見つけるための、この画面の見せ場。
export function AuditMatrixSection({ source, onRetry }: { source: Source<AuditMatrix>; onRetry: () => void }) {
  return (
    <PostureSection
      title={POSTURE_TEXT.audit.title}
      crawlerType={SCREEN_FETCH_SOURCE.postureAudit}
      source={source}
      onRetry={onRetry}
    >
      {(matrix) => <AuditMatrixView matrix={matrix} />}
    </PostureSection>
  )
}

function AuditMatrixView({ matrix }: { matrix: AuditMatrix }) {
  const {
    detailId, onlyIssues, setOnlyIssues, query, setQuery, selected, selectedCheck, isOpen, toggle, close,
  } = useAuditMatrixView(matrix)

  // 点検の結果が、1件もないときは、表も絞り込みも出さない
  if (matrix.rows().length === 0) {
    return <p className="text-sm text-ink-muted">{POSTURE_TEXT.audit.empty}</p>
  }

  const columns = matrix.columns()
  const rows = matrix.rows({ onlyIssues, query })

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-4 text-sm">
        <label className="flex items-center gap-2 text-ink">
          <input
            type="checkbox"
            checked={onlyIssues}
            onChange={(e) => setOnlyIssues(e.target.checked)}
          />
          {POSTURE_TEXT.audit.onlyIssues}
        </label>
        <input
          type="search"
          aria-label={POSTURE_TEXT.audit.search}
          placeholder={POSTURE_TEXT.audit.search}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          className="rounded-ui bg-line border border-line px-3 py-1.5 text-sm text-ink placeholder:text-ink-muted"
        />
        <span className="text-xs text-ink-muted">{POSTURE_TEXT.audit.legend}</span>
      </div>

      {rows.length === 0 ? (
        <p className="text-sm text-ink-muted">
          {onlyIssues && !query.trim() ? POSTURE_TEXT.audit.noIssues : POSTURE_TEXT.audit.noMatch}
        </p>
      ) : (
        // 表は横にスクロールできる。リポジトリ名の列の固定は、PC 幅（sm 以上）だけ（スマホ幅では他の項目が隠れるため）
        <div className="relative overflow-x-auto">
          <table aria-label={POSTURE_TEXT.audit.title} className="min-w-full text-sm border-separate border-spacing-0">
            <thead>
              <tr>
                <th scope="col" className="sm:sticky sm:left-0 sm:z-10 bg-surface px-3 py-2 text-left text-xs font-medium text-ink-muted border-b border-line">
                  {POSTURE_TEXT.audit.repoColumn}
                </th>
                {columns.map((column) => (
                  <th key={column.key} scope="col" className="px-3 py-2 text-left text-xs font-medium text-ink-muted border-b border-line whitespace-nowrap">
                    {column.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((audit) => (
                <Fragment key={audit.repo}>
                <tr>
                  <th scope="row" aria-label={audit.repo} className="sm:sticky sm:left-0 sm:z-10 bg-surface px-3 py-2 text-left font-medium text-ink whitespace-nowrap border-b border-line">
                    {/* スマホ幅では所有者名を省き、列を狭くして他の項目を見やすくする */}
                    <span className="sm:hidden" aria-hidden="true">{audit.repo.split('/')[1] ?? audit.repo}</span>
                    <span className="hidden sm:inline" aria-hidden="true">{audit.repo}</span>
                  </th>
                  {columns.map((column) => (
                    <AuditCheckCell
                      key={column.key}
                      audit={audit}
                      column={column}
                      isOpen={isOpen(audit.repo, column.key)}
                      detailId={detailId}
                      onToggle={() => toggle(audit.repo, column.key)}
                    />
                  ))}
                </tr>
                {/* 押した項目の詳細と直し方は、その行のすぐ下に出す（表の下まで目を動かさなくてよい） */}
                {selected?.repo === audit.repo && selectedCheck && (
                  <tr>
                    <td colSpan={columns.length + 1} className="p-0 border-b border-line">
                      {/* 横にスクロールしても、詳細は見えている範囲に固定する */}
                      <AuditCheckDetail id={detailId} repo={audit.repo} check={selectedCheck} onClose={close} />
                    </td>
                  </tr>
                )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}

    </div>
  )
}
