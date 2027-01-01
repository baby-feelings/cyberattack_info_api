import { type OsvVulnerabilityOut } from '../../api/client'
import { DetailRow } from '../shared/DetailRow'
import { Markdown } from '../shared/Markdown'
import { safeHttpUrl } from '../shared/safeUrl'
import { TONE_CLS } from '../shared/tones'

// OSV の行を開いたときの詳細（説明・修正済みバージョン・エイリアス・参考リンク）
export function OsvRowDetail({ item }: { item: OsvVulnerabilityOut }) {
  return (
    <DetailRow colSpan={7}>
      {/* 詳細は GitHub Advisory 由来のマークダウン。見出し・表・コードなどを整えて表示する */}
      {item.details && <Markdown source={item.details} />}
      {item.fixed_versions.length > 0 && (
        <p className="flex flex-wrap items-center gap-1.5">
          <span className="text-ink-muted">修正済みバージョン:</span>
          {item.fixed_versions.map(v => (
            <span key={v} className={`px-1.5 py-0.5 rounded-ui border ${TONE_CLS.accent} text-[10px] font-mono`}>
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
    </DetailRow>
  )
}
