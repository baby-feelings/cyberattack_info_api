import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import type { ScanToolStat } from '../../api/client'
import { ScanToolStrip } from './ScanToolStrip'
import { CODESCAN_TEXT as T } from './codescanPanelConfig'

const tool = (name: string, label: string, count: number, excepted = 0): ScanToolStat => ({
  name, label, description: `${label}の説明`, count, excepted_count: excepted,
})
const TOOLS = [
  tool('semgrep', 'コード', 3),
  tool('gitleaks', 'シークレット', 0),
  tool('zizmor', 'Actions', 0, 2),
  tool('crypto', '暗号', 0),
]

describe('ScanToolStrip', () => {
  it('shows one tile per tool with its label, description and count', () => {
    render(<ScanToolStrip tools={TOOLS} selected={null} onSelect={() => {}} loading={false} />)
    const tiles = screen.getAllByRole('button')
    expect(tiles).toHaveLength(TOOLS.length)
    expect(within(tiles[0]).getByText('コード')).toBeInTheDocument()
    expect(within(tiles[0]).getByText('コードの説明')).toBeInTheDocument()
    expect(within(tiles[0]).getByText('3 件')).toBeInTheDocument()
  })

  it('says "0 findings within scope" for a tool with no findings and no exceptions', () => {
    render(<ScanToolStrip tools={TOOLS} selected={null} onSelect={() => {}} loading={false} />)
    const secret = screen.getByRole('button', { name: /シークレット/ })
    expect(within(secret).getByText(T.toolZero)).toBeInTheDocument()
  })

  it('shows the exception count instead when only exceptions remain', () => {
    render(<ScanToolStrip tools={TOOLS} selected={null} onSelect={() => {}} loading={false} />)
    const actions = screen.getByRole('button', { name: /Actions/ })
    expect(within(actions).getByText(T.toolExcepted(2))).toBeInTheDocument()
    expect(within(actions).queryByText(T.toolZero)).toBeNull()
  })

  it('does not claim "0 within scope" for a tool that has findings', () => {
    render(<ScanToolStrip tools={TOOLS} selected={null} onSelect={() => {}} loading={false} />)
    const code = screen.getByRole('button', { name: /コード/ })
    expect(within(code).queryByText(T.toolZero)).toBeNull()
  })

  it('selects a tool on click, and clears it when the selected tile is clicked again', async () => {
    const onSelect = vi.fn()
    const { rerender } = render(<ScanToolStrip tools={TOOLS} selected={null} onSelect={onSelect} loading={false} />)
    await userEvent.click(screen.getByRole('button', { name: /暗号/ }))
    expect(onSelect).toHaveBeenLastCalledWith('crypto')

    rerender(<ScanToolStrip tools={TOOLS} selected="crypto" onSelect={onSelect} loading={false} />)
    await userEvent.click(screen.getByRole('button', { name: /暗号/ }))
    expect(onSelect).toHaveBeenLastCalledWith(null)
  })

  it('marks only the selected tile as pressed', () => {
    render(<ScanToolStrip tools={TOOLS} selected="zizmor" onSelect={() => {}} loading={false} />)
    expect(screen.getByRole('button', { name: /Actions/ })).toHaveAttribute('aria-pressed', 'true')
    expect(screen.getByRole('button', { name: /コード/ })).toHaveAttribute('aria-pressed', 'false')
  })

  it('shows the scope note exactly once, not on every tile', () => {
    render(<ScanToolStrip tools={TOOLS} selected={null} onSelect={() => {}} loading={false} />)
    expect(screen.getAllByText(T.scopeNote)).toHaveLength(1)
  })

  it('shows placeholders while loading, without claiming any count', () => {
    render(<ScanToolStrip tools={[]} selected={null} onSelect={() => {}} loading />)
    expect(screen.queryByText(T.toolZero)).toBeNull()
    expect(screen.getByRole('status')).toBeInTheDocument()
  })
})
