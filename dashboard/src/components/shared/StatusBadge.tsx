// 状態の表示（文言と色）。画面ごとの設定ファイルが、状態から、これを引く
export interface BadgeStyle {
  label: string
  cls: string
}

// 状態のバッジ（言語・実行環境、Docker イメージで共通）
export function StatusBadge({ badge }: { badge: BadgeStyle }) {
  return (
    <span className={`inline-block px-1.5 py-0.5 rounded-ui text-xs font-medium border whitespace-nowrap ${badge.cls}`}>
      {badge.label}
    </span>
  )
}
