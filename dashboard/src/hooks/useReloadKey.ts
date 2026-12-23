import { useCallback, useState } from 'react'

// 再読み込みの回数と、それを増やす関数。回数を useFetched に渡すと、同じ条件のまま取り直す
export function useReloadKey(): [number, () => void] {
  const [key, setKey] = useState(0)
  const reload = useCallback(() => setKey(n => n + 1), [])
  return [key, reload]
}
