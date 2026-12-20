import type { ReactNode } from 'react'

// 見出しの頭に、端末のプロンプト風の「>」を付ける（ハッカー風の要素。控えめに、見出しだけに使う）。
// 記号は飾りなので、読み上げには含めない（aria-hidden）。
export function PromptHeading({
  as: Tag = 'h3', id, className = '', children,
}: {
  as?: 'h2' | 'h3'
  id?: string
  className?: string
  children: ReactNode
}) {
  return (
    <Tag id={id} className={`flex items-center gap-2 font-semibold text-ink ${className}`.trim()}>
      <span aria-hidden="true" className="font-mono text-accent">&gt;</span>
      {children}
    </Tag>
  )
}
