export interface SegmentOption<T> {
  value: T
  label: string
}

type SegmentTone = 'accent' | 'alert'

// 選択中のボタンの色
const TONE_CLS: Record<SegmentTone, string> = {
  accent: 'bg-accent text-canvas',
  alert: 'bg-sev-alert text-canvas',
}

// 見出し付きの切り替えボタン（どれか1つを選ぶ）。期間・運用状態・並び順などの絞り込みで共通
export function SegmentedControl<T>({
  groupLabel, caption, options, value, onChange, tone = 'accent',
}: {
  groupLabel: string
  caption: string
  options: readonly SegmentOption<T>[]
  value: T
  onChange: (next: T) => void
  tone?: SegmentTone
}) {
  return (
    <div
      role="group"
      aria-label={groupLabel}
      className="flex items-center gap-1 bg-line/60 border border-line rounded-ui px-2.5 py-1.5"
    >
      <span className="text-[10px] text-ink-muted whitespace-nowrap">{caption}</span>
      {options.map(opt => (
        <button
          key={opt.label}
          onClick={() => onChange(opt.value)}
          aria-pressed={value === opt.value}
          className={`px-2 py-0.5 rounded-ui text-[11px] font-medium transition-colors ${
            value === opt.value ? TONE_CLS[tone] : 'text-ink-muted hover:text-ink'
          }`}
        >
          {opt.label}
        </button>
      ))}
    </div>
  )
}
