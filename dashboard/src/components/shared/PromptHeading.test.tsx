import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { PromptHeading } from './PromptHeading'

describe('PromptHeading', () => {
  it('見出しの頭にプロンプト風の > を付け、読み上げには含めない', () => {
    render(<PromptHeading>概要</PromptHeading>)
    const heading = screen.getByRole('heading', { name: '概要' })
    const prompt = heading.querySelector('span[aria-hidden="true"]')
    expect(prompt?.textContent).toBe('>')
  })

  it('既定は h3。as で h2 にでき、id も付けられる', () => {
    render(<PromptHeading as="h2" id="x">設定</PromptHeading>)
    const heading = screen.getByRole('heading', { level: 2, name: '設定' })
    expect(heading).toHaveAttribute('id', 'x')
    expect(screen.queryByRole('heading', { level: 3 })).toBeNull()
  })

  it('className を足せる', () => {
    render(<PromptHeading className="text-xl">大きい見出し</PromptHeading>)
    expect(screen.getByRole('heading')).toHaveClass('text-xl')
  })
})
