import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SegmentedControl } from './SegmentedControl'

const OPTIONS = [{ value: 'a', label: 'A' }, { value: null, label: 'すべて' }]

describe('SegmentedControl', () => {
  it('names the group and marks only the current option', () => {
    render(<SegmentedControl groupLabel="並び順" caption="並び順:" options={OPTIONS} value={null} onChange={vi.fn()} />)
    expect(screen.getByRole('group', { name: '並び順' })).toHaveTextContent('並び順:')
    expect(screen.getByRole('button', { name: 'すべて' })).toHaveAttribute('aria-pressed', 'true')
    expect(screen.getByRole('button', { name: 'A' })).toHaveAttribute('aria-pressed', 'false')
  })

  it('reports the value of the clicked option', async () => {
    const onChange = vi.fn()
    render(<SegmentedControl groupLabel="g" caption="g:" options={OPTIONS} value={null} onChange={onChange} />)
    await userEvent.click(screen.getByRole('button', { name: 'A' }))
    expect(onChange).toHaveBeenCalledExactlyOnceWith('a')
  })

  it('uses the tone only for the current option', () => {
    render(<SegmentedControl groupLabel="g" caption="g:" options={OPTIONS} value="a" onChange={vi.fn()} tone="alert" />)
    expect(screen.getByRole('button', { name: 'A' })).toHaveClass('bg-sev-alert')
    expect(screen.getByRole('button', { name: 'すべて' })).not.toHaveClass('bg-sev-alert')
  })
})
