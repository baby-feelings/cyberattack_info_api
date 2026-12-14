import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { HealthStatus } from './HealthStatus'
import { fetchDbHealth, fetchHealth } from '../api/client'

vi.mock('../api/client', () => ({
  fetchHealth: vi.fn(),
  fetchDbHealth: vi.fn(),
}))

const mockedFetchHealth = vi.mocked(fetchHealth)
const mockedFetchDbHealth = vi.mocked(fetchDbHealth)

// /health は DB に触れない浅いチェックなので、db_connected は null（#687）
const okHealth = { status: 'ok' as const, environment: 'production', db_connected: null }

describe('HealthStatus', () => {
  afterEach(() => {
    vi.resetAllMocks()
  })

  it('shows the server status title, with an API row and a DB connection row', async () => {
    mockedFetchHealth.mockResolvedValueOnce(okHealth)
    mockedFetchDbHealth.mockResolvedValueOnce({ db_connected: true })
    render(<HealthStatus />)

    expect(screen.getByText('サーバー稼働状況')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByText('OK')).toBeInTheDocument())
    await waitFor(() => expect(screen.getByText('正常')).toBeInTheDocument())
    expect(screen.getByText('API')).toBeInTheDocument()
    expect(screen.getByText('DB 接続')).toBeInTheDocument()
    // 実行環境の行は表示しない（本番では常に同じ値で、情報にならないため）
    expect(screen.queryByText('実行環境')).not.toBeInTheDocument()
    expect(screen.queryByText('本番環境')).not.toBeInTheDocument()
  })

  it('shows API OK and DB error independently when only the DB is down', async () => {
    mockedFetchHealth.mockResolvedValueOnce(okHealth)
    mockedFetchDbHealth.mockResolvedValueOnce({ db_connected: false })
    render(<HealthStatus />)

    await waitFor(() => expect(screen.getByText('OK')).toBeInTheDocument())
    await waitFor(() => expect(screen.getByText('エラー')).toBeInTheDocument())
  })

  it('shows the DB error when the DB check itself fails, while the API stays OK', async () => {
    mockedFetchHealth.mockResolvedValueOnce(okHealth)
    mockedFetchDbHealth.mockRejectedValueOnce(new Error('API error 403: /health/db'))
    render(<HealthStatus />)

    await waitFor(() => expect(screen.getByText('OK')).toBeInTheDocument())
    await waitFor(() => expect(screen.getByText('エラー')).toBeInTheDocument())
  })

  it('shows UNREACHABLE when the health check fails', async () => {
    mockedFetchHealth.mockRejectedValueOnce(new Error('network error'))
    mockedFetchDbHealth.mockRejectedValueOnce(new Error('network error'))
    render(<HealthStatus />)

    await waitFor(() => expect(screen.getByText('UNREACHABLE')).toBeInTheDocument())
    await waitFor(() => expect(screen.getByText('エラー')).toBeInTheDocument())
  })

  it('re-fetches both checks when the refresh button is clicked', async () => {
    mockedFetchHealth.mockResolvedValue(okHealth)
    mockedFetchDbHealth.mockResolvedValue({ db_connected: true })
    render(<HealthStatus />)
    await waitFor(() => expect(mockedFetchHealth).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(mockedFetchDbHealth).toHaveBeenCalledTimes(1))

    fireEvent.click(screen.getByTitle('再確認'))
    await waitFor(() => expect(mockedFetchHealth).toHaveBeenCalledTimes(2))
    await waitFor(() => expect(mockedFetchDbHealth).toHaveBeenCalledTimes(2))
  })

  it('shows a degraded status as its raw uppercased value, not UNREACHABLE', async () => {
    mockedFetchHealth.mockResolvedValueOnce({
      status: 'degraded', environment: 'production', db_connected: null,
    })
    mockedFetchDbHealth.mockResolvedValueOnce({ db_connected: true })
    render(<HealthStatus />)

    await waitFor(() => expect(screen.getByText('DEGRADED')).toBeInTheDocument())
  })
})
