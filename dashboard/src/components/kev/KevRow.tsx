import { useState } from 'react'
import { ExternalLink, ChevronDown, ChevronUp } from 'lucide-react'
import { type VulnerabilityOut } from '../../api/client'
import { nvdUrl } from '../shared/externalLinks'


// EPSSスコア（0.0〜1.0）の高さに応じた色分け（重要度バッジに準じた配色）
function epssColorClass(score: number): string {
  if (score >= 0.5) return 'text-sev-alert'
  if (score >= 0.1) return 'text-sev-high'
  if (score >= 0.01) return 'text-sev-notice'
  return 'text-ink-muted'
}

export function KevRow({ item }: { item: VulnerabilityOut }) {
  const [open, setOpen] = useState(false)
  const dateAdded = new Date(item.date_added).toLocaleDateString('ja-JP', {
    year: 'numeric', month: 'short', day: 'numeric',
  })

  return (
    <>
      <tr
        aria-expanded={open}
        className="hover:bg-line/40 transition-colors cursor-pointer"
        onClick={() => setOpen(o => !o)}
      >
        <td className="py-2.5 pr-3">
          <a
            href={nvdUrl(item.cve_id)}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 font-mono text-accent hover:text-accent text-xs transition-colors"
            onClick={e => e.stopPropagation()}
          >
            {item.cve_id}
            <ExternalLink size={9} />
          </a>
        </td>
        <td className="py-2.5 pr-3 text-xs tabular-nums whitespace-nowrap">
          {item.epss_score !== null ? (
            // 数字に小さな棒を添え、悪用されやすさ（0〜100%）をひと目で比べられるようにする
            <span className={`flex items-center gap-1.5 ${epssColorClass(item.epss_score)}`}>
              <span className="w-11">{(item.epss_score * 100).toFixed(1)}%</span>
              <span aria-hidden className="block h-1 w-10 rounded-full bg-line overflow-hidden">
                <span
                  className="block h-full rounded-full bg-current"
                  style={{ width: `${Math.max(3, Math.min(100, item.epss_score * 100))}%` }}
                />
              </span>
            </span>
          ) : (
            <span className="text-ink-muted">—</span>
          )}
        </td>
        <td className="py-2.5 pr-3">
          <p className="text-ink text-xs truncate max-w-[160px]">{item.vendor_project}</p>
        </td>
        <td className="py-2.5 pr-3">
          <p className="text-ink text-xs truncate max-w-[160px]">{item.product}</p>
        </td>
        <td className="py-2.5 pr-3">
          <p className="text-ink-muted text-xs truncate max-w-[280px]">{item.vulnerability_name}</p>
        </td>
        <td className="py-2.5 text-xs text-ink-muted tabular-nums whitespace-nowrap">
          {dateAdded}
        </td>
        <td className="py-2.5 pl-2 text-right">
          {open
            ? <ChevronUp size={12} className="text-ink-muted ml-auto" />
            : <ChevronDown size={12} className="text-ink-muted ml-auto" />}
        </td>
      </tr>

      {/* 展開: 詳細説明・推奨対処・EPSS詳細 */}
      {open && (
        <tr className="bg-line/30">
          <td colSpan={7} className="px-4 py-3 text-xs text-ink-muted space-y-2">
            <p className="leading-relaxed whitespace-pre-wrap">{item.description}</p>
            {item.required_action && (
              <p>
                <span className="text-ink-muted">推奨対処:</span> {item.required_action}
              </p>
            )}
            {item.epss_score !== null && (
              <p>
                <span className="text-ink-muted">EPSS（悪用確率）:</span>{' '}
                <span className={epssColorClass(item.epss_score)}>
                  {(item.epss_score * 100).toFixed(2)}%
                </span>
                {item.epss_percentile !== null && (
                  <> （パーセンタイル {(item.epss_percentile * 100).toFixed(1)}%）</>
                )}
                {item.epss_updated_at && (
                  <span className="text-ink-muted">
                    {' '}· 更新: {new Date(item.epss_updated_at).toLocaleDateString('ja-JP')}
                  </span>
                )}
              </p>
            )}
          </td>
        </tr>
      )}
    </>
  )
}
