import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { fetchDepsOpsList, fetchDepsOpsStats } from './depsops'

function jsonResponse(body: unknown, init: { ok?: boolean; status?: number } = {}) {
  return {
    ok: init.ok ?? true,
    status: init.status ?? 200,
    json: () => Promise.resolve(body),
  } as Response
}

describe('api/depsops', () => {
  let fetchMock: ReturnType<typeof vi.fn>

  beforeEach(() => {
    fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  describe('fetchDepsOpsList', () => {
    it('sends the session token as Authorization, not the public key (Issue #737)', async () => {
      fetchMock.mockResolvedValueOnce(jsonResponse({ total: 0, page: 1, per_page: 50, data: [] }))
      await fetchDepsOpsList({ authToken: 'session-abc' })
      const [, opts] = fetchMock.mock.calls[0]
      expect(opts.headers).toEqual({ Authorization: 'Bearer session-abc' })
    })

    it('sends the X-API-KEY header and default pagination', async () => {
      fetchMock.mockResolvedValueOnce(jsonResponse({ total: 0, page: 1, per_page: 50, data: [] }))
      await fetchDepsOpsList({})
      const [url, opts] = fetchMock.mock.calls[0]
      expect(url).toContain('/api/depsops?')
      expect(url).toContain('page=1')
      expect(url).toContain('per_page=50')
      expect(opts.headers).toHaveProperty('X-API-KEY')
    })

    it('omits repo/action when not set', async () => {
      fetchMock.mockResolvedValueOnce(jsonResponse({ total: 0, page: 1, per_page: 50, data: [] }))
      await fetchDepsOpsList({})
      const [url] = fetchMock.mock.calls[0]
      expect(url).not.toContain('repo=')
      expect(url).not.toContain('action=')
    })

    it('includes repo and action filters when provided', async () => {
      fetchMock.mockResolvedValueOnce(jsonResponse({ total: 0, page: 1, per_page: 50, data: [] }))
      await fetchDepsOpsList({ repo: 'baby-feelings/app-two', action: 'flagged' })
      const [url] = fetchMock.mock.calls[0]
      expect(url).toContain('repo=baby-feelings%2Fapp-two')
      expect(url).toContain('action=flagged')
    })
  })

  describe('fetchDepsOpsList latestOnly', () => {
    it('sends latest_only only when asked (the default keeps the full history)', async () => {
      fetchMock.mockResolvedValue(jsonResponse({ total: 0, page: 1, per_page: 50, data: [] }))
      await fetchDepsOpsList({ latestOnly: true })
      await fetchDepsOpsList({})

      const urls = fetchMock.mock.calls.map((c) => String(c[0]))
      expect(urls[0]).toContain('latest_only=true')
      expect(urls[1]).not.toContain('latest_only')
    })
  })

  describe('fetchDepsOpsStats', () => {
    it('sends the session token as Authorization, not the public key (Issue #737)', async () => {
      fetchMock.mockResolvedValueOnce(jsonResponse({ repos: [] }))
      await fetchDepsOpsStats('active', 'session-abc')
      const [, opts] = fetchMock.mock.calls[0]
      expect(opts.headers).toEqual({ Authorization: 'Bearer session-abc' })
    })

    it('sends the X-API-KEY header and returns repo stats in one request', async () => {
      fetchMock.mockResolvedValueOnce(
        jsonResponse({ repos: [{ repo_full_name: 'u/r', count: 3 }] }),
      )
      const res = await fetchDepsOpsStats()
      expect(res.repos).toEqual([{ repo_full_name: 'u/r', count: 3 }])
      expect(fetchMock).toHaveBeenCalledTimes(1)
      const [url, opts] = fetchMock.mock.calls[0]
      expect(url).toContain('/api/depsops/stats')
      expect(opts.headers).toHaveProperty('X-API-KEY')
    })
  })

  describe('operating status filter', () => {
    it('sends operating on the list and stats requests only for active / inactive', async () => {
      fetchMock.mockResolvedValue(jsonResponse({ total: 0, page: 1, per_page: 50, data: [], repos: [] }))
      await fetchDepsOpsList({ operating: 'active' })
      expect(fetchMock.mock.calls[0][0]).toContain('operating=active')
      await fetchDepsOpsList({ operating: 'all' })
      expect(fetchMock.mock.calls[1][0]).not.toContain('operating=')
      await fetchDepsOpsStats('inactive')
      expect(fetchMock.mock.calls[2][0]).toContain('/api/depsops/stats?operating=inactive')
      await fetchDepsOpsStats()
      expect(fetchMock.mock.calls[3][0]).toMatch(/\/api\/depsops\/stats$/)
    })
  })
})
