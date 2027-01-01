import { useState, type ReactNode } from 'react'
import { ChevronDown, ChevronUp } from 'lucide-react'

interface ExpandableRowProps {
  // 要約の行のセル（<td>）。行内のリンク・ボタンは、クリックの伝播を止めると開閉しない
  children: ReactNode
  // 開いたときに、要約の行の下に出す行（<tr>）
  detail: ReactNode
  // 開閉の印のセルに足すクラス（列幅の指定など）
  toggleClassName?: string
}

// 一覧の「行を押すと詳細が開く」表示。開閉の状態と印を、ここに1か所だけ持つ
export function ExpandableRow({ children, detail, toggleClassName = '' }: ExpandableRowProps) {
  const [open, setOpen] = useState(false)
  const Chevron = open ? ChevronUp : ChevronDown

  return (
    <>
      <tr
        aria-expanded={open}
        className="hover:bg-line/40 transition-colors cursor-pointer"
        onClick={() => setOpen(o => !o)}
      >
        {children}
        <td className={`py-2.5 pl-2 text-right ${toggleClassName}`.trim()}>
          <Chevron size={12} className="text-ink-muted ml-auto" />
        </td>
      </tr>
      {open && detail}
    </>
  )
}
