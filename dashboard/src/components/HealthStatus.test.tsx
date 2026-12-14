import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react'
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

// 「API」「DB 接続」の行（role=group・名前つき）。同じ文字（正常・エラー）が 2 行に出るため、行ごとに探す
const row = (name: string) => within(screen.getByRole('group', { name }))

describe('HealthStatus', () => {
  afterEach(() => {
    vi.resetAllMocks()
  })

  it('shows the server status title, with an API row and a DB connection row', async () => {
    mockedFetchHealth.mockResolvedValueOnce(okHealth)
    mockedFetchDbHealth.mockResolvedValueOnce({ db_connected: true })
    render(<HealthStatus />)

    expect(screen.getByText('サーバー稼働状況')).toBeInTheDocument()
    await waitFor(() => expect(row('API').getByText('正常')).toBeInTheDocument())
    await waitFor(() => expect(row('DB 接続').getByText('正常')).toBeInTheDocument())
    expect(screen.queryByText('OK')).not.toBeInTheDocument()
    expect(screen.getByText('API')).toBeInTheDocument()
    expect(screen.getByText('DB 接続')).toBeInTheDocument()
    // 実行環境の行は表示しない（本番では常に同じ値で、情報にならないため）
    expect(screen.queryByText('実行環境')).not.toBeInTheDocument()
    expect(screen.queryByText('本番環境')).not.toBeInTheDocument()
  })

  it('shows API normal and DB error independently when only the DB is down', async () => {
    mockedFetchHealth.mockResolvedValueOnce(okHealth)
    mockedFetchDbHealth.mockResolvedValueOnce({ db_connected: false })
    render(<HealthStatus />)

    await waitFor(() => expect(row('API').getByText('正常')).toBeInTheDocument())
    await waitFor(() => expect(row('DB 接続').getByText('エラー')).toBeInTheDocument())
  })

  it('shows the DB error when the DB check itself fails, while the API stays normal', async () => {
    mockedFetchHealth.mockResolvedValueOnce(okHealth)
    mockedFetchDbHealth.mockRejectedValueOnce(new Error('API error 403: /health/db'))
    render(<HealthStatus />)

    await waitFor(() => expect(row('API').getByText('正常')).toBeInTheDocument())
    await waitFor(() => expect(row('DB 接続').getByText('エラー')).toBeInTheDocument())
  })

  it('shows an error on the API row when the health check fails', async () => {
    mockedFetchHealth.mockRejectedValueOnce(new Error('network error'))
    mockedFetchDbHealth.mockRejectedValueOnce(new Error('network error'))
    render(<HealthStatus />)

    await waitFor(() => expect(row('API').getByText('エラー')).toBeInTheDocument())
    await waitFor(() => expect(row('DB 接続').getByText('エラー')).toBeInTheDocument())
    expect(screen.queryByText('UNREACHABLE')).not.toBeInTheDocument()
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

  it('shows a degraded status as its raw uppercased value, not an error', async () => {
    mockedFetchHealth.mockResolvedValueOnce({
      status: 'degraded', environment: 'production', db_connected: null,
    })
    mockedFetchDbHealth.mockResolvedValueOnce({ db_connected: true })
    render(<HealthStatus />)

    await waitFor(() => expect(screen.getByText('DEGRADED')).toBeInTheDocument())
  })
})
