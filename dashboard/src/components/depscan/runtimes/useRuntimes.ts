import { useCallback, useState } from 'react'
import {
  fetchRuntimes, fetchRuntimeRepos, fetchRuntimeReleases, type OperatingStatus,
} from '../../../api/client'
import { useFetched } from '../../../hooks/useFetched'
import { useReloadKey } from '../../../hooks/useReloadKey'
import { INITIAL_FILTERS, type Filters } from './runtimesConfig'
import { useOperatingRepos } from '../useOperatingRepos'

// 言語・実行環境の取得と、絞り込みの状態（画面は、これを読んで描くだけ）
export function useRuntimes(authToken?: string) {
  const [filters, setFilters] = useState<Filters>(INITIAL_FILTERS)
  // 再読み込みのボタンで、3つの取得（一覧・アプリ一覧・推奨の版）を取り直す
  const [reloadKey, reload] = useReloadKey()

  // 一覧。条件が変わるたびに取り直す
  const list = useFetched(useCallback(() => fetchRuntimes({
    repo: filters.repo, runtime: filters.runtime, needsAction: filters.needsActionOnly,
    operating: filters.operating, authToken,
  }), [filters, authToken]), reloadKey)

  const repos = useOperatingRepos(fetchRuntimeRepos, authToken, filters.operating, reloadKey)

  // 推奨の版の表示（失敗しても、一覧の表示は妨げない）
  const releases = useFetched(useCallback(() => fetchRuntimeReleases(authToken), [authToken]), reloadKey)

  function update(patch: Partial<Filters>) {
    setFilters(f => ({ ...f, ...patch }))
  }

  function handleOperating(operating: OperatingStatus) {
    // 切り替え先に無いアプリを選んだままにしないよう、アプリの選択は外す
    update({ operating, repo: null })
  }

  return {
    filters, update, handleOperating, loading: list.loading, reload,
    failed: list.error !== undefined,
    items: (list.error === undefined && list.data?.data) || [],
    repos,
    releases: (releases.error === undefined && releases.data?.data) || [],
  }
}
