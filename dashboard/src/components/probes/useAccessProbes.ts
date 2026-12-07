import { useCallback, useEffect, useState } from 'react'
import { fetchAccessProbes, type AccessProbeDay } from '../../api/accessProbes'
import { UnauthorizedError } from '../../api/shared'
import { PROBES_DAYS } from './probesConfig'

export type ProbesState =
  | { status: 'loading' }
  | { status: 'ready'; days: AccessProbeDay[] }
  | { status: 'forbidden' }
  | { status: 'error' }

// 攻撃試行の集計を取得する。`attempt` を条件に含め、再読み込みで取り直す。
// setState は完了時（.then）だけにする（効果内の同期 setState を避ける）
export function useAccessProbes(authToken: string, onUnauthorized: () => void) {
  const [attempt, setAttempt] = useState(0)
  const [result, setResult] = useState<{ attempt: number; state: ProbesState } | null>(null)

  useEffect(() => {
    let cancelled = false
    // 取得の失敗は、ここで種類に分ける（同期的な例外も、非同期の失敗も同じに扱う）
    const load = async (): Promise<ProbesState | 'unauthorized'> => {
      try {
        return { status: 'ready', days: await fetchAccessProbes(authToken, PROBES_DAYS) }
      } catch (error) {
        if (error instanceof UnauthorizedError) return 'unauthorized'
        // 管理者以外は 403。サーバーの詳細は出さず、固定の案内にする
        const forbidden = error instanceof Error && error.message.endsWith(' 403')
        return { status: forbidden ? 'forbidden' : 'error' }
      }
    }
    void load().then((outcome) => {
      if (cancelled) return
      if (outcome === 'unauthorized') onUnauthorized()
      else setResult({ attempt, state: outcome })
    })
    return () => { cancelled = true }
  }, [authToken, attempt, onUnauthorized])

  const state: ProbesState = result?.attempt === attempt ? result.state : { status: 'loading' }
  const reload = useCallback(() => setAttempt((n) => n + 1), [])
  return { state, reload }
}
