import type { OperatingStatus } from '../../api/client'
import { SegmentedControl, type SegmentOption } from './SegmentedControl'

// 運用中／運用停止中の切り替え（DEPSCAN・DEPSOPS・CODESCAN で共通）。
// 運用を止めたアプリ（バックエンドの INACTIVE_REPOS）の脆弱性が、運用中のものに混ざって
// 見にくくなるのを避けるため、分けて見られるようにする。表示名はポートフォリオと同じ
const OPTIONS: SegmentOption<OperatingStatus>[] = [
  { value: 'active', label: '運用中' },
  { value: 'inactive', label: '運用停止中' },
  { value: 'all', label: 'すべて' },
]

export function OperatingFilter({
  value, onChange,
}: { value: OperatingStatus; onChange: (next: OperatingStatus) => void }) {
  return (
    <SegmentedControl
      groupLabel="運用状態フィルター" caption="運用状態:"
      options={OPTIONS} value={value} onChange={onChange}
    />
  )
}
