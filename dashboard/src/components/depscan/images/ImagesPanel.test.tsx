import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ImagesPanel } from './ImagesPanel'
import { IMAGES_TEXT, IMAGE_STATE_BADGE, RUNNING_STATE_BADGE } from './imagesConfig'
import { fetchImages, type RepoImageOut } from '../../../api/client'

vi.mock('../../../api/client', async () => ({
  ...await vi.importActual<typeof import('../../../api/client')>('../../../api/client'),
  fetchImages: vi.fn(),
}))
vi.mock('../../../api/crawlerLogs', () => ({ fetchCrawlerLogs: vi.fn().mockResolvedValue([]) }))

const mocked = vi.mocked(fetchImages)

function image(overrides: Partial<RepoImageOut> = {}): RepoImageOut {
  return {
    repo_full_name: 'me/app-one', source_path: 'docker-compose.yml', image: 'caddy', tag: '2.11.9',
    state: 'ok', recommended_version: null, release_url: null, cve_ids: [], checked_at: '2026-12-23T16:00:00Z',
    running_state: null, running_tag: null,
    ...overrides,
  }
}

const OUTDATED = image({
  image: 'grafana/grafana', tag: '13.4.0', state: 'outdated', recommended_version: '13.4.1',
  release_url: 'https://github.com/grafana/grafana/releases/tag/v13.4.1', cve_ids: ['CVE-2026-1', 'CVE-2026-2'],
})

function respond(data: RepoImageOut[]) {
  mocked.mockResolvedValue({
    total: data.length, needs_action: data.filter((i) => i.state === 'outdated').length, data,
  })
}

const table = () => screen.findByRole('table', { name: IMAGES_TEXT.tableLabel })

beforeEach(() => {
  vi.clearAllMocks()
  respond([
    OUTDATED,
    image({ repo_full_name: 'me/app-two', image: 'example/tool', tag: 'latest', state: 'unmonitored' }),
    image(),
  ])
})

describe('ImagesPanel', () => {
  it('shows the recommended version, the release link and the CVEs of an outdated image', async () => {
    render(<ImagesPanel authToken="tok" />)
    const row = within(await table()).getAllByRole('row')[1]
    expect(row).toHaveTextContent('13.4.0')
    expect(row).toHaveTextContent(IMAGE_STATE_BADGE.outdated.label)
    expect(within(row).getByRole('link', { name: /13\.4\.1/ })).toHaveAttribute('href', OUTDATED.release_url)
    expect(within(row).getByTitle('CVE-2026-1, CVE-2026-2')).toHaveTextContent('2 件')
    expect(mocked).toHaveBeenCalledWith({ operating: 'active', authToken: 'tok' })
  })

  it('does not link a release URL that is not http(s)', async () => {
    respond([{ ...OUTDATED, release_url: 'javascript:alert(1)' }])
    render(<ImagesPanel />)
    expect(await table()).toHaveTextContent('13.4.1')
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })

  it('shows what the server is running, with the running tag only when it differs', async () => {
    respond([
      image({ running_state: 'mismatch', running_tag: '2.10.0' }),
      image({ image: 'grafana/grafana', tag: '13.4.1', running_state: 'match', running_tag: '13.4.1' }),
      image({ image: 'redis', tag: '7' }),
    ])
    render(<ImagesPanel />)
    const [, mismatch, match, notReported] = within(await table()).getAllByRole('row')
    expect(mismatch).toHaveTextContent(`${RUNNING_STATE_BADGE.mismatch.label}2.10.0`)
    expect(match).toHaveTextContent(RUNNING_STATE_BADGE.match.label)
    expect(within(match).getAllByText('13.4.1')).toHaveLength(1)
    expect(notReported).not.toHaveTextContent(RUNNING_STATE_BADGE.stale.label)
    expect(within(notReported).getByText(IMAGES_TEXT.notCompared))
      .toHaveAttribute('title', IMAGES_TEXT.notComparedReason)
  })

  it('does not break the image name, tag and file path in the middle', async () => {
    respond([image({ image: 'ghcr.io/zaproxy/zaproxy', tag: '2.17.1', source_path: 'deploy/zap/docker-compose.yml' })])
    render(<ImagesPanel />)
    const row = within(await table()).getAllByRole('row')[1]
    for (const text of ['ghcr.io/zaproxy/zaproxy', '2.17.1', 'deploy/zap/docker-compose.yml']) {
      expect(within(row).getByText(text)).toHaveClass('whitespace-nowrap')
    }
  })

  it('gives every state its own label', () => {
    const labels = Object.values(IMAGE_STATE_BADGE).map((b) => b.label)
    expect(new Set(labels).size).toBe(labels.length)
  })

  it('narrows the list by app and by needs-action without fetching again', async () => {
    const user = userEvent.setup()
    render(<ImagesPanel />)
    expect(within(await table()).getAllByRole('row')).toHaveLength(4)

    await user.click(screen.getByRole('button', { name: /app-two/ }))
    expect(within(await table()).getAllByRole('row')).toHaveLength(2)

    await user.click(screen.getByRole('button', { name: IMAGES_TEXT.needsActionOnly }))
    expect(screen.getByText(IMAGES_TEXT.emptyNeedsAction)).toBeInTheDocument()
    expect(mocked).toHaveBeenCalledTimes(1)
  })

  it('keeps an image whose running version differs under needs-action', async () => {
    const user = userEvent.setup()
    respond([image({ running_state: 'mismatch', running_tag: '2.10.0' }), image({ image: 'redis', tag: '7' })])
    render(<ImagesPanel />)
    await table()

    await user.click(screen.getByRole('button', { name: IMAGES_TEXT.needsActionOnly }))

    const rows = within(await table()).getAllByRole('row')
    expect(rows).toHaveLength(2)
    expect(rows[1]).toHaveTextContent(RUNNING_STATE_BADGE.mismatch.label)
    expect(screen.getByTitle(IMAGES_TEXT.badgeNeedsAction)).toHaveTextContent('1')
  })

  it('switches to the apps out of operation and clears the selected app', async () => {
    const user = userEvent.setup()
    render(<ImagesPanel authToken="tok" />)
    await table()
    await user.click(screen.getByRole('button', { name: /app-two/ }))

    respond([image({ repo_full_name: 'me/stopped', tag: '2.0.0' })])
    await user.click(screen.getByRole('button', { name: '運用停止中' }))

    // 選んでいた app-two は切り替え先に無い。選択が残ると、一覧が空になる
    expect(await screen.findByText('me/stopped')).toBeInTheDocument()
    expect(mocked).toHaveBeenLastCalledWith({ operating: 'inactive', authToken: 'tok' })
  })

  it('distinguishes a failure from an empty list, and recovers on reload', async () => {
    mocked.mockRejectedValueOnce(new Error('boom'))
    const user = userEvent.setup()
    render(<ImagesPanel />)
    expect(await screen.findByText(IMAGES_TEXT.failed)).toBeInTheDocument()
    expect(screen.queryByText(IMAGES_TEXT.empty)).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /再読み込み/ }))
    expect(await table()).toBeInTheDocument()
  })

  it('says so when there is no image', async () => {
    respond([])
    render(<ImagesPanel />)
    expect(await screen.findByText(IMAGES_TEXT.empty)).toBeInTheDocument()
  })
})
