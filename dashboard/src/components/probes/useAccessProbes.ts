import { useCallback, useEffect } from 'react'
import { fetchAccessProbes, type AccessProbeDay } from '../../api/accessProbes'
import { UnauthorizedError } from '../../api/shared'
import { useFetched } from '../../hooks/useFetched'
import { useReloadKey } from '../../hooks/useReloadKey'
import { PROBES_DAYS } from './probesConfig'

export type ProbesState =
  | { status: 'loading' }
  | { status: 'ready'; days: AccessProbeDay[] }
  | { status: 'forbidden' }
  | { status: 'error' }

// 失敗の種類を、画面の状態にする。管理者以外は 403。サーバーの詳細は出さず、固定の案内にする
function failedState(error: unknown): ProbesState {
  const forbidden = error instanceof Error && error.message.endsWith(' 403')
  return { status: forbidden ? 'forbidden' : 'error' }
}

// 攻撃試行の集計を取得する。セッションの期限切れ（401）は、呼び出し側に知らせ、画面は取得中のままにする
export function useAccessProbes(authToken: string, onUnauthorized: () => void) {
  const [reloadKey, reload] = useReloadKey()
  const { data, loading, error } = useFetched(
    useCallback(async () => fetchAccessProbes(authToken, PROBES_DAYS), [authToken]), reloadKey,
  )
  const unauthorized = error instanceof UnauthorizedError

  useEffect(() => {
    if (unauthorized && !loading) onUnauthorized()
  }, [unauthorized, loading, onUnauthorized])

  const state: ProbesState =
    loading || unauthorized ? { status: 'loading' }
      : error !== undefined ? failedState(error)
        : { status: 'ready', days: data ?? [] }
  return { state, reload }
}
