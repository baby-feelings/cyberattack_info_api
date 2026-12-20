import type { ScanToolStat } from '../../api/client'
import { CODESCAN_TEXT as T } from './codescanPanelConfig'
import { ScanToolTile } from './ScanToolTile'

// 検査の種類の帯。どの種類を検査していて、それぞれ何件かを、一覧の上に並べる。
// 注意書き（0 件は範囲内の結果・TLS 等は対象外）は、区画ごとではなく、帯に 1 度だけ書く
export function ScanToolStrip({ tools, selected, onSelect, loading }: {
  tools: ScanToolStat[]
  // 絞り込み中の種類（null = すべて）
  selected: string | null
  onSelect: (name: string | null) => void
  loading: boolean
}) {
  return (
    <section aria-label={T.toolStripLabel} className="flex flex-col gap-2">
      {loading && tools.length === 0 ? (
        <div role="status" aria-label={T.toolStripLabel} className="h-24 rounded-ui bg-line/60 animate-pulse" />
      ) : (
        <ul className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-2">
          {tools.map((tool) => (
            <li key={tool.name} className="min-w-0 flex">
              <ScanToolTile
                tool={tool}
                selected={selected === tool.name}
                onSelect={() => onSelect(selected === tool.name ? null : tool.name)}
              />
            </li>
          ))}
        </ul>
      )}
      <p className="text-xs text-ink-muted">{T.scopeNote}</p>
    </section>
  )
}
