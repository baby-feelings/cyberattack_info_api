import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AccessProbesPanel } from './AccessProbesPanel'
import { topEntries } from './topEntries'
import { PROBES_TEXT } from './probesConfig'
import { fetchAccessProbes, type AccessProbeDay } from '../../api/accessProbes'
import { UnauthorizedError } from '../../api/shared'

vi.mock('../../api/accessProbes', () => ({ fetchAccessProbes: vi.fn() }))
const mocked = vi.mocked(fetchAccessProbes)

const day = (over: Partial<AccessProbeDay> = {}): AccessProbeDay => ({
  day: '2026-12-07', total: 100, probes: 10, ok_hits: 0,
  paths: { '/.env': 6, '/wp-login.php': 4 }, ips: { '198.51.100.7': 10 }, ...over,
})

beforeEach(() => { mocked.mockReset() })

describe('topEntries', () => {
  it('sums the counts across days and sorts them in descending order', () => {
    const days = [day({ paths: { '/a': 1, '/b': 5 } }), day({ paths: { '/a': 7 } })]
    expect(topEntries(days, (d) => d.paths)).toEqual([['/a', 8], ['/b', 5]])
  })
})

describe('AccessProbesPanel', () => {
  it('shows the daily table, the top paths and the top ips', async () => {
    mocked.mockResolvedValue([day()])
    render(<AccessProbesPanel authToken="t" onUnauthorized={vi.fn()} />)

    expect(await screen.findByRole('table', { name: PROBES_TEXT.title })).toHaveTextContent('2026-12-07')
    expect(screen.getByRole('region', { name: PROBES_TEXT.topPaths })).toHaveTextContent('/.env')
    expect(screen.getByRole('region', { name: PROBES_TEXT.topIps })).toHaveTextContent('198.51.100.7')
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('warns when a probe was answered with 200', async () => {
    mocked.mockResolvedValue([day({ ok_hits: 2 })])
    render(<AccessProbesPanel authToken="t" onUnauthorized={vi.fn()} />)

    expect(await screen.findByRole('alert')).toHaveTextContent(PROBES_TEXT.okHitWarning)
  })

  it('shows the responses that need a look separately from the 200s', async () => {
    mocked.mockResolvedValue([day({ review_hits: 3 })])
    render(<AccessProbesPanel authToken="t" onUnauthorized={vi.fn()} />)

    expect(await screen.findByRole('alert')).toHaveTextContent(PROBES_TEXT.reviewWarning)
    expect(screen.getByRole('columnheader', { name: PROBES_TEXT.columns.reviewHits })).toBeInTheDocument()
    expect(screen.queryByText(PROBES_TEXT.okHitWarning)).not.toBeInTheDocument()
  })

  it('shows an empty state when nothing is collected yet', async () => {
    mocked.mockResolvedValue([])
    render(<AccessProbesPanel authToken="t" onUnauthorized={vi.fn()} />)

    expect(await screen.findByText(PROBES_TEXT.empty)).toBeInTheDocument()
  })

  it('tells non-admins that the screen is admin only (403)', async () => {
    mocked.mockImplementation(async () => { throw new Error('Access probes API error: 403') })
    render(<AccessProbesPanel authToken="t" onUnauthorized={vi.fn()} />)

    expect(await screen.findByRole('alert')).toHaveTextContent(PROBES_TEXT.adminOnly)
  })

  it('shows a fixed error message for other failures', async () => {
    mocked.mockImplementation(async () => { throw new Error('Access probes API error: 500') })
    render(<AccessProbesPanel authToken="t" onUnauthorized={vi.fn()} />)

    expect(await screen.findByRole('alert')).toHaveTextContent(PROBES_TEXT.loadError)
  })

  it('logs out when the session has expired (401)', async () => {
    mocked.mockImplementation(async () => { throw new UnauthorizedError('expired') })
    const onUnauthorized = vi.fn()
    render(<AccessProbesPanel authToken="t" onUnauthorized={onUnauthorized} />)

    await waitFor(() => expect(onUnauthorized).toHaveBeenCalled())
  })

  it('reloads when the reload button is pressed', async () => {
    mocked.mockResolvedValue([day()])
    render(<AccessProbesPanel authToken="t" onUnauthorized={vi.fn()} />)
    await screen.findByRole('table')

    await userEvent.click(screen.getByRole('button', { name: PROBES_TEXT.reload }))

    await waitFor(() => expect(mocked).toHaveBeenCalledTimes(2))
  })
})
