import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { SeverityBadge } from './Badge'

const CLASS_MAP = {
  CRITICAL: 'bg-sev-alert/15 text-sev-alert border-sev-alert/30',
  HIGH: 'bg-sev-high/15 text-sev-high border-sev-high/30',
}

describe('SeverityBadge', () => {
  it('renders the severity text with its mapped class', () => {
    render(<SeverityBadge severity="CRITICAL" classMap={CLASS_MAP} />)
    const badge = screen.getByText('CRITICAL')
    expect(badge.className).toContain('text-sev-alert')
  })

  it('falls back to a generic class for an unmapped severity', () => {
    render(<SeverityBadge severity="LOW" classMap={CLASS_MAP} />)
    const badge = screen.getByText('LOW')
    expect(badge.className).toContain('bg-line')
  })

  it('renders "N/A" for a null severity', () => {
    render(<SeverityBadge severity={null} classMap={CLASS_MAP} />)
    expect(screen.getByText('N/A')).toBeInTheDocument()
  })
})
