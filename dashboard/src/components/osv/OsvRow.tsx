import { useState } from 'react'
import { ExternalLink, ChevronDown, ChevronUp } from 'lucide-react'
import { type OsvVulnerabilityOut } from '../../api/client'
import { SeverityBadge } from '../shared/VulnPanelParts'
import { safeHttpUrl } from '../shared/safeUrl'
import { nvdUrl, osvUrl } from '../shared/externalLinks'

import { Markdown } from '../shared/Markdown'

// エコシステムのバッジは、色で区別せず（名前が書いてある）、1 種類の落ち着いた色にそろえる
const ECO_BADGE_CLS = 'bg-line text-ink-muted'

function EcoBadge({ eco }: { eco: string }) {
  return (
    <span className={`inline-block px-1.5 py-0.5 rounded-ui text-xs font-medium whitespace-nowrap ${ECO_BADGE_CLS}`}>
      {eco}
    </span>
  )
}

export function OsvRow({
  item, severityClassMap,
}: { item: OsvVulnerabilityOut; severityClassMap: Record<string, string> }) {
  const [open, setOpen] = useState(false)
  const cveAliases = item.aliases.filter(a => a.startsWith('CVE-'))
  const modifiedDate = new Date(item.modified).toLocaleDateString('ja-JP', {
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
          <SeverityBadge severity={item.severity} classMap={severityClassMap} />
          {item.cvss_score != null && (
            <span className="block text-[10px] text-ink-muted mt-0.5 tabular-nums">
              {item.cvss_score.toFixed(1)}
            </span>
          )}
        </td>
        <td className="py-2.5 pr-3">
          {/* OSV ID */}
          <a
            href={osvUrl(item.osv_id)}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 font-mono text-accent hover:text-accent text-xs transition-colors"
            onClick={e => e.stopPropagation()}
          >
            {item.osv_id}
            <ExternalLink size={9} />
          </a>
          {/* CVE エイリアス */}
          {cveAliases.length > 0 && (
            <div className="flex flex-wrap gap-1 mt-0.5">
              {cveAliases.slice(0, 2).map(cve => (
                <a
                  key={cve}
                  href={nvdUrl(cve)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-[10px] font-mono text-ink-muted hover:text-ink"
                  onClick={e => e.stopPropagation()}
                >
                  {cve}
                </a>
              ))}
            </div>
          )}
        </td>
        <td className="py-2.5 pr-3">
          <EcoBadge eco={item.ecosystem} />
        </td>
        <td className="py-2.5 pr-3">
          <p className="text-ink font-mono text-xs">{item.package_name}</p>
          {item.fixed_versions.length > 0 && (
            <p className="text-accent text-[10px] mt-0.5">
              fix: {item.fixed_versions[0]}
            </p>
          )}
        </td>
        <td className="py-2.5 pr-3">
          <p className="text-ink-muted text-xs truncate max-w-[240px]">{item.summary}</p>
        </td>
        <td className="py-2.5 text-xs text-ink-muted tabular-nums whitespace-nowrap">
          {modifiedDate}
        </td>
        <td className="py-2.5 pl-2 text-right">
          {open
            ? <ChevronUp size={12} className="text-ink-muted ml-auto" />
            : <ChevronDown size={12} className="text-ink-muted ml-auto" />}
        </td>
      </tr>

      {/* 展開: 詳細・修正バージョン・参考リンク */}
      {open && (
        <tr className="bg-line/30">
          <td colSpan={7} className="px-4 py-3 text-xs text-ink-muted space-y-2">
            {/* 詳細は GitHub Advisory 由来のマークダウン。見出し・表・コードなどを整えて表示する */}
            {item.details && <Markdown source={item.details} />}
            {item.fixed_versions.length > 0 && (
              <p className="flex flex-wrap items-center gap-1.5">
                <span className="text-ink-muted">修正済みバージョン:</span>
                {item.fixed_versions.map(v => (
                  <span key={v} className="px-1.5 py-0.5 rounded-ui bg-accent/15 text-accent border border-accent/30 text-[10px] font-mono">
                    {v}
                  </span>
                ))}
              </p>
            )}
            {item.aliases.length > 0 && (
              <p className="flex flex-wrap items-center gap-1.5">
                <span className="text-ink-muted">エイリアス:</span>
                {item.aliases.map(a => (
                  <span key={a} className="text-[10px] font-mono text-ink-muted">{a}</span>
                ))}
              </p>
            )}
            {item.references.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {item.references.map(url => (
                  safeHttpUrl(url) ? (
                    <a
                      key={url}
                      href={url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-accent hover:text-accent underline underline-offset-2 text-[10px] break-all"
                    >
                      {url}
                    </a>
                  ) : (
                    // http(s) 以外（javascript: 等）はリンクにしない（XSS 対策）
                    <span key={url} className="text-ink-muted text-[10px] break-all">{url}</span>
                  )
                ))}
              </div>
            )}
          </td>
        </tr>
      )}
    </>
  )
}
