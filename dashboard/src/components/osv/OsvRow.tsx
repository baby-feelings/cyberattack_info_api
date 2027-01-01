import { ExternalLink } from 'lucide-react'
import { type OsvVulnerabilityOut } from '../../api/client'
import { SeverityBadge } from '../shared/VulnPanelParts'
import { nvdUrl, osvUrl } from '../shared/externalLinks'
import { formatRowDate } from '../shared/dateFormat'
import { ID_LINK } from '../shared/tableStyles'
import { ExpandableRow } from '../shared/ExpandableRow'
import { OsvRowDetail } from './OsvRowDetail'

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
  const cveAliases = item.aliases.filter(a => a.startsWith('CVE-'))
  const modifiedDate = formatRowDate(item.modified)

  return (
    <ExpandableRow detail={<OsvRowDetail item={item} />}>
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
          className={ID_LINK}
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
                className="text-[10px] font-mono text-ink-muted hover:text-ink whitespace-nowrap"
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
    </ExpandableRow>
  )
}
