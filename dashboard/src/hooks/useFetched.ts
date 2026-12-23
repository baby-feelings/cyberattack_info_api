import { useEffect, useRef, useState } from 'react'

interface Settled<T> {
  // この結果を取得したときの取得関数。現在の取得関数と違えば「取得中」とみなす
  source: () => Promise<T>
  // 取得したときの「再読み込みの回数」。現在の回数と違えば「取得中」とみなす
  attempt: number
  data: T | null
  // 失敗の理由（成功なら undefined）
  error?: unknown
}

// 取得の識別（どの取得関数を、何回目の再読み込みで始めたか）
interface Started<T> {
  fetcher: () => Promise<T>
  attempt: number
}

// 取得関数（条件が変わると、別の関数になる）の結果を保持する。
// - loading は、状態として持たず、「最後に取得を終えた関数が、いまの関数と違う」ことから導く。
//   効果の中で、同期的に状態を更新しない（react-hooks/set-state-in-effect の指摘への対応）
// - 取得に失敗したら、前の結果を残して、取得中を終える。失敗を画面に出す呼び出し側は、error を見る
// - 条件の変更で古い取得が遅れて届いても、結果を捨てる
// - 同じ取得関数・同じ再読み込みの回数の取得は、重複して走らせない（開発時の二重実行や、
//   null から同じ関数に戻ったときに、取得済みの結果を使い回す）。失敗した取得は、次の機会に取り直す
// - fetcher が null のときは、何も取得せず、前の結果を残す（loading は false）
// 呼び出し側は、fetcher を useCallback で包み、条件を依存に入れる。同じ条件で取り直すときは、reloadKey を増やす。
export function useFetched<T>(
  fetcher: (() => Promise<T>) | null, reloadKey = 0,
): { data: T | null; loading: boolean; error?: unknown } {
  const [settled, setSettled] = useState<Settled<T> | null>(null)
  const startedRef = useRef<Started<T> | null>(null)

  useEffect(() => {
    if (fetcher === null) return
    const started = startedRef.current
    if (started !== null && started.fetcher === fetcher && started.attempt === reloadKey) return
    const token: Started<T> = { fetcher, attempt: reloadKey }
    startedRef.current = token
    fetcher()
      .then(data => {
        if (startedRef.current === token) setSettled({ source: fetcher, attempt: reloadKey, data })
      })
      .catch((reason: unknown) => {
        if (startedRef.current !== token) return
        startedRef.current = null
        const error = reason ?? new Error('fetch failed')  // 理由が無くても、失敗と分かるようにする
        setSettled(prev => ({ source: fetcher, attempt: reloadKey, data: prev?.data ?? null, error }))
      })
  }, [fetcher, reloadKey])

  return {
    data: settled?.data ?? null,
    error: settled?.error,
    loading: fetcher !== null && (settled?.source !== fetcher || settled.attempt !== reloadKey),
  }
}
