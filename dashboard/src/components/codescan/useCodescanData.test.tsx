import { act, renderHook, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import * as client from '../../api/client'
import { useCodescanData } from './useCodescanData'

vi.mock('../../api/client', () => ({
  fetchCodescanList: vi.fn(),
  fetchCodescanStats: vi.fn(),
}))

const mocked = vi.mocked(client)

beforeEach(() => {
  vi.clearAllMocks()
  mocked.fetchCodescanList.mockResolvedValue({ total: 90, page: 1, per_page: 30, data: [] })
  mocked.fetchCodescanStats.mockResolvedValue({
    total: 90, excepted_total: 0, repos: [], severities: [], tools: [],
  })
})

const lastListCall = () => mocked.fetchCodescanList.mock.calls.at(-1)![0]

describe('useCodescanData: tool filter', () => {
  it('starts with no tool selected and does not send tool', async () => {
    const { result } = renderHook(() => useCodescanData('tok'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.tool).toBeNull()
    expect(lastListCall().tool).toBeNull()
  })

  it('sends the selected tool to the list API and returns to page 1', async () => {
    const { result } = renderHook(() => useCodescanData('tok'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    act(() => result.current.setPage(3))
    await waitFor(() => expect(lastListCall().page).toBe(3))

    act(() => result.current.handleTool('crypto'))

    await waitFor(() => expect(lastListCall().tool).toBe('crypto'))
    expect(lastListCall().page).toBe(1)
    expect(result.current.tool).toBe('crypto')
  })

  it('clears the filter with null', async () => {
    const { result } = renderHook(() => useCodescanData('tok'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    act(() => result.current.handleTool('zizmor'))
    await waitFor(() => expect(lastListCall().tool).toBe('zizmor'))

    act(() => result.current.handleTool(null))

    await waitFor(() => expect(lastListCall().tool).toBeNull())
  })

  it('keeps the selected repo and does not refetch the stats when the tool changes', async () => {
    const { result } = renderHook(() => useCodescanData('tok'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    act(() => result.current.handleRepo('baby-feelings/app-one'))
    await waitFor(() => expect(lastListCall().repo).toBe('baby-feelings/app-one'))
    const statsCalls = mocked.fetchCodescanStats.mock.calls.length

    act(() => result.current.handleTool('iac'))

    await waitFor(() => expect(lastListCall().tool).toBe('iac'))
    expect(lastListCall().repo).toBe('baby-feelings/app-one')
    // 帯は常にすべての種類を見せるので、種類を変えても統計は取り直さない
    expect(mocked.fetchCodescanStats.mock.calls.length).toBe(statsCalls)
  })
})
