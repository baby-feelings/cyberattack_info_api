import { Eye, EyeOff } from 'lucide-react'
import { ToggleButton } from './ToggleButton'

// 例外（受容・影響なし・誤検知）にした検知を、一覧に含めるかの切り替え（DEPSCAN・CODESCAN で共通）。
// 初期表示は「含めない」（本当に対応が必要な検知だけを見せるため）。例外の件数が分かるときは添える
export function ExceptedToggle({
  active, onToggle, count,
}: { active: boolean; onToggle: () => void; count?: number }) {
  return (
    <ToggleButton icon={active ? Eye : EyeOff} active={active} onToggle={onToggle} tone="neutral">
      例外を含む{count !== undefined && count > 0 ? `（${count}）` : ''}
    </ToggleButton>
  )
}
