import { useCallback, useMemo, useState } from 'react'
import { fetchImages, type OperatingStatus, type RepoImageOut } from '../../../api/client'
import { useFetched } from '../../../hooks/useFetched'
import { useReloadKey } from '../../../hooks/useReloadKey'
import { TrackedImage } from './TrackedImage'

export interface ImageRepoStat {
  repo: string
  total: number
  needsAction: number
}

// アプリごとの件数。対応が必要な数が多いアプリを先頭に、同数ならアプリ名順
function summarize(items: RepoImageOut[]): ImageRepoStat[] {
  const stats = new Map<string, ImageRepoStat>()
  for (const item of items) {
    const stat = stats.get(item.repo_full_name) ?? { repo: item.repo_full_name, total: 0, needsAction: 0 }
    stat.total += 1
    if (new TrackedImage(item).needsAction) stat.needsAction += 1
    stats.set(item.repo_full_name, stat)
  }
  return [...stats.values()].sort((a, b) => b.needsAction - a.needsAction || a.repo.localeCompare(b.repo))
}

// Docker イメージの取得と、絞り込みの状態。運用状態ごとに全件を取得し、ほかの絞り込みは手元で行う
export function useImages(authToken?: string) {
  const [reloadKey, reload] = useReloadKey()
  const [operating, setOperating] = useState<OperatingStatus>('active')
  const [repo, setRepo] = useState<string | null>(null)
  const [needsActionOnly, setNeedsActionOnly] = useState(false)
  const { data, loading, error } = useFetched(
    useCallback(() => fetchImages({ operating, authToken }), [operating, authToken]), reloadKey,
  )

  const all = useMemo(() => (error === undefined && data?.data) || [], [data, error])
  const repos = useMemo(() => summarize(all), [all])
  const items = all.filter((item) =>
    (repo === null || item.repo_full_name === repo) && (!needsActionOnly || new TrackedImage(item).needsAction))

  function handleOperating(next: OperatingStatus) {
    // 切り替え先に無いアプリを選んだままにしないよう、アプリの選択は外す
    setOperating(next)
    setRepo(null)
  }

  return {
    operating, handleOperating,
    loading,
    failed: error !== undefined,
    total: all.length,
    items, repos, repo, setRepo, needsActionOnly,
    toggleNeedsAction: () => setNeedsActionOnly((on) => !on),
    reload,
  }
}
