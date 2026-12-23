import { useEffect, useMemo, useState } from 'react'
import { fetchImages, type RepoImageOut } from '../../api/client'

export interface ImageRepoStat {
  repo: string
  total: number
  needsAction: number
}

interface FetchResult {
  // この結果を取得したときの条件。今の条件と違えば「取得中」とみなす
  key: string
  items: RepoImageOut[]
  failed: boolean
}

const isOutdated = (item: RepoImageOut) => item.state === 'outdated'

// アプリごとの件数。対応が必要な数が多いアプリを先頭に、同数ならアプリ名順
function summarize(items: RepoImageOut[]): ImageRepoStat[] {
  const stats = new Map<string, ImageRepoStat>()
  for (const item of items) {
    const stat = stats.get(item.repo_full_name) ?? { repo: item.repo_full_name, total: 0, needsAction: 0 }
    stat.total += 1
    if (isOutdated(item)) stat.needsAction += 1
    stats.set(item.repo_full_name, stat)
  }
  return [...stats.values()].sort((a, b) => b.needsAction - a.needsAction || a.repo.localeCompare(b.repo))
}

// Docker イメージの取得と、絞り込みの状態。全件を1回で取得し、絞り込みは手元で行う
export function useImages(authToken?: string) {
  const [result, setResult] = useState<FetchResult | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [repo, setRepo] = useState<string | null>(null)
  const [needsActionOnly, setNeedsActionOnly] = useState(false)
  const key = `${authToken ?? ''}|${attempt}`

  useEffect(() => {
    let cancelled = false
    fetchImages(authToken)
      .then((res) => { if (!cancelled) setResult({ key, items: res.data, failed: false }) })
      .catch(() => { if (!cancelled) setResult({ key, items: [], failed: true }) })
    return () => { cancelled = true }
  }, [authToken, key])

  const all = useMemo(() => result?.items ?? [], [result])
  const repos = useMemo(() => summarize(all), [all])
  const items = all.filter((item) =>
    (repo === null || item.repo_full_name === repo) && (!needsActionOnly || isOutdated(item)))

  return {
    loading: result?.key !== key,
    failed: result?.failed ?? false,
    total: all.length,
    items, repos, repo, setRepo, needsActionOnly,
    toggleNeedsAction: () => setNeedsActionOnly((on) => !on),
    reload: () => setAttempt((n) => n + 1),
  }
}
