import type { ReactNode } from 'react'
import type { LucideIcon } from 'lucide-react'
import { TONE_CLS } from './tones'

type ToggleTone = 'high' | 'alert' | 'accent' | 'neutral'

// オンのときの色。オフのときは、どれも同じ
const ON_CLS: Record<ToggleTone, string> = {
  high: TONE_CLS.high,
  alert: TONE_CLS.alert,
  accent: TONE_CLS.accent,
  neutral: 'bg-line/30 text-ink border-line/50',
}
const OFF_CLS = 'bg-line/60 text-ink-muted border-line hover:text-ink'

// 絞り込みのオン・オフを切り替えるボタン（「更新が必要なものだけ」「解決済みを含む」など）で共通
export function ToggleButton({
  icon: Icon, active, onToggle, tone, className = '', children,
}: {
  icon: LucideIcon
  active: boolean
  onToggle: () => void
  tone: ToggleTone
  className?: string
  children: ReactNode
}) {
  return (
    <button
      type="button"
      onClick={onToggle}
      aria-pressed={active}
      className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-ui text-xs font-medium border transition-colors ${
        active ? ON_CLS[tone] : OFF_CLS
      } ${className}`}
    >
      <Icon size={12} />
      {children}
    </button>
  )
}
