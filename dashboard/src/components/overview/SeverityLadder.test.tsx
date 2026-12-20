import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { SeverityLadder } from './SeverityLadder'
import { LADDER_TEXT } from './overviewConfig'
import type { LadderBandView } from './ThreatSnapshot'

const bands: LadderBandView[] = [
  { key: 'info', label: '情報', tone: 'info', count: 4 },
  { key: 'notice', label: '警告', tone: 'notice', count: 0 },
  { key: 'alert', label: '重大', tone: 'alert', count: null },
  { key: 'exploited', label: '悪用確認済み', tone: 'critical', count: 1 },
]

describe('SeverityLadder', () => {
  it('4 段を、ラベルと件数つきで並べる', () => {
    render(<SeverityLadder bands={bands} />)
    const items = screen.getAllByRole('listitem')
    expect(items).toHaveLength(4)
    expect(items[0]).toHaveTextContent('情報')
    expect(items[0]).toHaveTextContent('4 件')
    expect(items[3]).toHaveTextContent('悪用確認済み')
  })

  it('取得できない段は「不明」と出す（0 件とは区別する）', () => {
    render(<SeverityLadder bands={bands} />)
    expect(screen.getAllByRole('listitem')[2]).toHaveTextContent(LADDER_TEXT.unknown)
  })

  it('段ごとの色（重大は赤、悪用確認済みは紫）を使う', () => {
    render(<SeverityLadder bands={bands} />)
    const items = screen.getAllByRole('listitem')
    expect(items[2].querySelector('.text-sev-alert')).not.toBeNull()
    expect(items[3].querySelector('.text-sev-critical')).not.toBeNull()
  })

  it('数え方の注記を出す', () => {
    render(<SeverityLadder bands={bands} />)
    expect(screen.getByText(LADDER_TEXT.note)).toBeInTheDocument()
  })
})
