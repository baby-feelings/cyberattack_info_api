import { useCallback, useState, type FormEvent } from 'react'
import { fetchRepoDependencies, fetchRepoDependencyRepos, type OperatingStatus } from '../../api/client'
import { useFetched } from '../../hooks/useFetched'
import { useReloadKey } from '../../hooks/useReloadKey'
import { INITIAL_FILTERS, PER_PAGE, type Filters } from './dependenciesConfig'
import { useOperatingRepos } from './useOperatingRepos'

// 依存パッケージの取得と、絞り込み・検索・ページの状態（画面は、これを読んで描くだけ）
export function useDependencies(authToken?: string) {
  const [filters, setFilters] = useState<Filters>(INITIAL_FILTERS)
  // 入力欄の文字（「検索」またはEnterで filters に確定する）
  const [packageText, setPackageText] = useState('')
  const [versionText, setVersionText] = useState('')
  // 再読み込みのボタンで、一覧とアプリ一覧を取り直す
  const [reloadKey, reload] = useReloadKey()

  // 依存の一覧。条件が変わるたびに取り直す
  const { data, loading, error } = useFetched(useCallback(() => fetchRepoDependencies({
    page: filters.page, perPage: PER_PAGE, packageName: filters.packageName,
    version: filters.version, ecosystem: filters.ecosystem, repo: filters.repo,
    vulnerableOnly: filters.vulnerableOnly, operating: filters.operating, authToken,
  }), [filters, authToken]), reloadKey)
  // 失敗したときは、前の一覧を出さない
  const list = error === undefined ? data : null

  const repos = useOperatingRepos(fetchRepoDependencyRepos, authToken, filters.operating, reloadKey)

  function update(patch: Partial<Filters>) {
    setFilters(f => ({ ...f, ...patch, page: 1 }))
  }

  function handleOperating(operating: OperatingStatus) {
    // 切り替え先に無いアプリを選んだままにしないよう、アプリの選択は外す
    update({ operating, repo: null })
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault()
    update({ packageName: packageText, version: versionText })
  }

  function changePage(updater: (page: number) => number) {
    setFilters(f => ({ ...f, page: updater(f.page) }))
  }

  return {
    filters, update, handleOperating, handleSubmit, changePage,
    packageText, setPackageText, versionText, setVersionText,
    loading, reload,
    failed: error !== undefined,
    items: list?.data ?? [],
    total: list?.total ?? 0,
    totalPages: list ? Math.ceil(list.total / PER_PAGE) : 0,
    repos,
  }
}
