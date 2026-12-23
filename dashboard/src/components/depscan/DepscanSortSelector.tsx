import { SegmentedControl, type SegmentOption } from '../shared/SegmentedControl'

export type DepscanSort = 'severity' | 'date'

const OPTIONS: SegmentOption<DepscanSort>[] = [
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
    <SegmentedControl
      groupLabel="並び順" caption="並び順:"
      options={OPTIONS} value={value} onChange={onChange}
    />
  )
}
