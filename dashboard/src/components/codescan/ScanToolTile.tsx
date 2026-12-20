import type { ScanToolStat } from '../../api/client'
import { CODESCAN_TEXT as T, TOOL_STYLE, UNKNOWN_TOOL_STYLE } from './codescanPanelConfig'

// 検査の種類 1 つぶんの区画。押すと、その種類で一覧を絞り込む（もう一度押すと解除）。
// 件数が 0 のときは、「範囲内で 0 件」（緑）か、例外だけが残るときは「例外 N 件」と添える
export function ScanToolTile({ tool, selected, onSelect }: {
  tool: ScanToolStat
  selected: boolean
  onSelect: () => void
}) {
  const style = TOOL_STYLE[tool.name] ?? UNKNOWN_TOOL_STYLE
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-pressed={selected}
      className={`flex-1 flex flex-col gap-1 p-3 text-left min-w-0 border transition-colors ${
        selected ? 'border-accent bg-accent/5' : 'border-line hover:border-ink-muted'
      }`}
    >
      <span className="flex items-center gap-2 text-xs text-ink-muted">
        <span aria-hidden="true" className={`inline-block w-2 h-2 rounded-full shrink-0 ${style.dot}`} />
        <span className="font-semibold text-ink">{tool.label}</span>
      </span>
      <span className="text-2xl font-bold tabular-nums font-mono text-ink">{tool.count} 件</span>
      {tool.count === 0 && (
        tool.excepted_count > 0
          ? <span className="text-[11px] text-ink-muted">{T.toolExcepted(tool.excepted_count)}</span>
          : <span className="text-[11px] text-accent">{T.toolZero}</span>
      )}
      <span className="text-[11px] text-ink-muted leading-snug">{tool.description}</span>
    </button>
  )
}
