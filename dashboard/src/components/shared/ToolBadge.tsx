import { TOOL_BADGE_LABELS, TOOL_STYLE, UNKNOWN_TOOL_STYLE } from '../codescan/codescanPanelConfig'

// 検知した検査の種類を示す小さなバッジ（一覧の行・帯で共通）。種類ごとに色を変える。
// 未知の種類は、名前のまま地味な色で出す
export function ToolBadge({ tool }: { tool: string }) {
  const style = TOOL_STYLE[tool] ?? UNKNOWN_TOOL_STYLE
  return (
    <span className={`inline-block px-1.5 py-0.5 rounded-ui text-[10px] font-medium border whitespace-nowrap ${style.badge}`}>
      {TOOL_BADGE_LABELS[tool] ?? tool}
    </span>
  )
}
