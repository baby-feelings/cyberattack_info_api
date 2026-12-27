import { useId, useState } from 'react'
import type { AuditMatrix } from './model/AuditMatrix'

// 押して開いているセル（リポジトリ × 点検項目）
export interface SelectedCell { repo: string; key: string }

// 監査の表の、絞り込みと、開いているセルの状態
export function useAuditMatrixView(matrix: AuditMatrix) {
  const detailId = useId()
  // 初期は、改善が必要なものだけ（運用中のアプリで、直すべきところを先に見せる）
  const [onlyIssues, setOnlyIssues] = useState(true)
  const [query, setQuery] = useState('')
  const [selected, setSelected] = useState<SelectedCell | null>(null)

  const selectedCheck = selected
    ? matrix.rows({ query: selected.repo }).find((audit) => audit.repo === selected.repo)?.checkOf(selected.key)
    : undefined

  const isOpen = (repo: string, key: string) => selected?.repo === repo && selected.key === key

  return {
    detailId, onlyIssues, setOnlyIssues, query, setQuery, selected, selectedCheck, isOpen,
    toggle: (repo: string, key: string) => setSelected(isOpen(repo, key) ? null : { repo, key }),
    close: () => setSelected(null),
  }
}
