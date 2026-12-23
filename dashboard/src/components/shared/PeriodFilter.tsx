import { SegmentedControl, type SegmentOption } from './SegmentedControl'

// 期間の選択肢。value が null のときは「期間を絞らない（すべて）」
export type PeriodOption = SegmentOption<number | null>

// KEV・OSV 共通の期間切り替え（直近 N 日）。新しく出た脆弱性を先に見られるようにする
export function PeriodFilter({
  value, options, onChange,
}: {
  value: number | null
  options: PeriodOption[]
  onChange: (next: number | null) => void
}) {
  return (
    <SegmentedControl
      groupLabel="期間フィルター" caption="期間:"
      options={options} value={value} onChange={onChange}
    />
  )
}
