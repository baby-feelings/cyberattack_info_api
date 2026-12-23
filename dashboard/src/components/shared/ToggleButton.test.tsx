import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Bug } from 'lucide-react'
import { StatusBadge } from './StatusBadge'
import { ToggleButton } from './ToggleButton'

describe('ToggleButton', () => {
  it('shows whether it is on, and uses the tone only when on', () => {
    const { rerender } = render(<ToggleButton icon={Bug} active={false} onToggle={vi.fn()} tone="high">絞り込み</ToggleButton>)
    const button = screen.getByRole('button', { name: '絞り込み' })
    expect(button).toHaveAttribute('aria-pressed', 'false')
    expect(button).not.toHaveClass('text-sev-high')
    rerender(<ToggleButton icon={Bug} active onToggle={vi.fn()} tone="high">絞り込み</ToggleButton>)
    expect(button).toHaveAttribute('aria-pressed', 'true')
    expect(button).toHaveClass('text-sev-high')
  })

  it('calls onToggle and does not submit the surrounding form', async () => {
    const onToggle = vi.fn()
    const onSubmit = vi.fn()
    render(<form onSubmit={onSubmit}><ToggleButton icon={Bug} active={false} onToggle={onToggle} tone="alert">x</ToggleButton></form>)
    await userEvent.click(screen.getByRole('button', { name: 'x' }))
    expect(onToggle).toHaveBeenCalledOnce()
    expect(onSubmit).not.toHaveBeenCalled()
  })
})

describe('StatusBadge', () => {
  it('draws the given label and colors', () => {
    render(<StatusBadge badge={{ label: '要更新', cls: 'text-sev-high' }} />)
    expect(screen.getByText('要更新')).toHaveClass('text-sev-high')
  })
})
