import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { ThreatList } from './ThreatList'
import { THREATS_TEXT } from './overviewConfig'
import type { VulnerabilityOut } from '../../api/client'

const item = (id: string, name: string, date: string) => ({
  cve_id: id, vendor_project: 'Acme', product: 'Widget', vulnerability_name: name, description: 'd',
  required_action: null, date_added: date, epss_score: null,
}) as VulnerabilityOut

describe('ThreatList', () => {
  it('CVE・件名・追加日を、1 行ずつ出す（CVE は等幅）', () => {
    render(<ThreatList threats={[item('CVE-2026-0001', 'Acme Widget RCE', '2026-12-19')]} />)
    const row = screen.getByRole('listitem')
    expect(row).toHaveTextContent('Acme Widget RCE')
    expect(screen.getByText('CVE-2026-0001')).toHaveClass('font-mono')
    expect(screen.getByText('2026-12-19')).toBeInTheDocument()
  })

  it('0 件のときは、ないことを伝える', () => {
    render(<ThreatList threats={[]} />)
    expect(screen.getByText(THREATS_TEXT.none)).toBeInTheDocument()
  })

  it('取得できなかったときは、0 件と区別して伝える', () => {
    render(<ThreatList threats={null} />)
    expect(screen.getByText(THREATS_TEXT.unavailable)).toBeInTheDocument()
    expect(screen.queryByText(THREATS_TEXT.none)).toBeNull()
  })
})
