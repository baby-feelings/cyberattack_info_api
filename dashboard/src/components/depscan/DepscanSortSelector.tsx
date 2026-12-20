export type DepscanSort = 'severity' | 'date'

const OPTIONS: { value: DepscanSort; label: string }[] = [
  { value: 'severity', label: '重要度' },
  { value: 'date', label: '検知日' },
]

// 一覧の並び順の切り替え。既定は重要度順（対応が必要なものが上）。
// 検知日順にすると、検知した日ごとに区切って表示する
export function DepscanSortSelector({
  value, onChange,
}: {
  value: DepscanSort
  onChange: (sort: DepscanSort) => void
}) {
  return (
    <div role="group" aria-label="並び順" className="flex items-center gap-1 bg-line/60 border border-line rounded-ui px-2.5 py-1.5">
      <span className="text-[10px] text-ink-muted whitespace-nowrap">並び順:</span>
      {OPTIONS.map(opt => (
        <button
          key={opt.value}
          onClick={() => onChange(opt.value)}
          aria-pressed={value === opt.value}
          className={`px-2 py-0.5 rounded-ui text-[11px] font-medium transition-colors ${
            value === opt.value ? 'bg-accent text-canvas' : 'text-ink-muted hover:text-ink'
          }`}
        >
          {opt.label}
        </button>
      ))}
    </div>
  )
}
