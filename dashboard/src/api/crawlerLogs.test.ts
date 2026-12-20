import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { fetchCrawlerLogs } from './crawlerLogs'

function jsonResponse(body: unknown, init: { ok?: boolean; status?: number } = {}) {
  return {
    ok: init.ok ?? true,
    status: init.status ?? 200,
    json: () => Promise.resolve(body),
  } as Response
}

describe('api/crawlerLogs', () => {
  let fetchMock: ReturnType<typeof vi.fn>

  beforeEach(() => {
    fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    localStorage.clear()
  })

  describe('fetchCrawlerLogs authentication (Issue #739)', () => {
    it('uses the public key when not logged in', async () => {
      fetchMock.mockResolvedValueOnce(jsonResponse([]))
      await fetchCrawlerLogs({})
      expect(fetchMock.mock.calls[0][1].headers).toHaveProperty('X-API-KEY')
    })

    it('sends the stored session token as Authorization when logged in', async () => {
      localStorage.setItem('depscan_session_token', 'session-abc')
      fetchMock.mockResolvedValueOnce(jsonResponse([]))
      await fetchCrawlerLogs({ crawlerType: 'DEPSCAN' })
      expect(fetchMock.mock.calls[0][1].headers).toEqual({ Authorization: 'Bearer session-abc' })
    })

    it('falls back to the public key once when the session token is rejected', async () => {
      localStorage.setItem('depscan_session_token', 'expired')
      fetchMock
        .mockResolvedValueOnce(jsonResponse({}, { ok: false, status: 403 }))
        .mockResolvedValueOnce(jsonResponse([{ id: 1 }]))
      const logs = await fetchCrawlerLogs({ crawlerType: 'KEV' })
      expect(fetchMock).toHaveBeenCalledTimes(2)
      expect(fetchMock.mock.calls[1][1].headers).toHaveProperty('X-API-KEY')
      expect(logs).toHaveLength(1)
    })
  })

  describe('fetchCrawlerLogs', () => {
    it('includes crawler_type, status, and limit when provided', async () => {
      fetchMock.mockResolvedValueOnce(jsonResponse([]))
      await fetchCrawlerLogs({ crawlerType: 'DEPSCAN', status: 'success', limit: 1 })
      const [url] = fetchMock.mock.calls[0]
      expect(url).toContain('crawler_type=DEPSCAN')
      expect(url).toContain('status=success')
      expect(url).toContain('limit=1')
    })

    it('defaults limit to 30 when omitted', async () => {
      fetchMock.mockResolvedValueOnce(jsonResponse([]))
      await fetchCrawlerLogs({})
      const [url] = fetchMock.mock.calls[0]
      expect(url).toContain('limit=30')
    })

    it('omits crawler_type/status when not provided', async () => {
      fetchMock.mockResolvedValueOnce(jsonResponse([]))
      await fetchCrawlerLogs({})
      const [url] = fetchMock.mock.calls[0]
      expect(url).not.toContain('crawler_type=')
      expect(url).not.toContain('status=')
    })
  })
})
