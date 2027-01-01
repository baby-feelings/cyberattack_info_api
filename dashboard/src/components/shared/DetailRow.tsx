import { type ReactNode } from 'react'

// 開いた行の下に出す、詳細の行（表の全列を使う）
export function DetailRow({ colSpan, children }: { colSpan: number; children: ReactNode }) {
  return (
    <tr className="bg-line/30">
      <td colSpan={colSpan} className="px-4 py-3 text-xs text-ink-muted space-y-2">
        {children}
      </td>
    </tr>
  )
}
