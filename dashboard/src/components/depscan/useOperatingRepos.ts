import { useCallback } from 'react'
import type { OperatingStatus } from '../../api/client'
import { useFetched } from '../../hooks/useFetched'

type LoadRepos<T> = (authToken: string | undefined, operating: OperatingStatus) => Promise<{ repos: T[] }>

// 左のアプリ一覧の取得。運用状態を切り替えたときだけ取り直す。
// 切り替えた直後は、前の運用状態のアプリを出さない（再読み込みの間は、出したままにする）
export function useOperatingRepos<T>(
  load: LoadRepos<T>, authToken: string | undefined, operating: OperatingStatus, reloadKey: number,
): T[] {
  const { data, error } = useFetched(
    useCallback(async () => ({ operating, repos: (await load(authToken, operating)).repos }), [load, authToken, operating]),
    reloadKey,
  )
  return error === undefined && data?.operating === operating ? data.repos : []
}
