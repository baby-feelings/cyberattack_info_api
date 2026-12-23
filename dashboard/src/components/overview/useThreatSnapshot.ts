import { useCallback, useMemo } from 'react'
import { fetchCodescanStats, fetchDepscanStats, fetchRecent, fetchSlaReport } from '../../api/client'
import { useFetched } from '../../hooks/useFetched'
import { useReloadKey } from '../../hooks/useReloadKey'
import { OVERVIEW_OPERATING, RECENT_DAYS } from './overviewConfig'
import { ThreatSnapshot } from './ThreatSnapshot'

// 概要の予報・重要度の帯・新しい脅威の元になるデータを、取得して返す。
// 各取得は独立で、失敗した出所は null（不明）のまま、ほかには影響しない
export function useThreatSnapshot(authToken: string): {
  snapshot: ThreatSnapshot; loading: boolean; reload: () => void
} {
  // 再読み込みのボタンを押すたびに増やし、すべての出所を取り直す
  const [attempt, reload] = useReloadKey()
  const depscan = useFetched(useCallback(() => fetchDepscanStats(authToken, OVERVIEW_OPERATING), [authToken]), attempt)
  const codescan = useFetched(useCallback(() => fetchCodescanStats(authToken, OVERVIEW_OPERATING), [authToken]), attempt)
  const overdue = useFetched(
    useCallback(async () => (await fetchSlaReport(authToken, OVERVIEW_OPERATING)).summary.overdue, [authToken]), attempt,
  )
  const recent = useFetched(useCallback(() => fetchRecent(RECENT_DAYS), []), attempt)

  const snapshot = useMemo(
    () => new ThreatSnapshot({
      depscan: depscan.data, codescan: codescan.data, overdue: overdue.data, recent: recent.data,
    }),
    [depscan.data, codescan.data, overdue.data, recent.data],
  )
  const loading = depscan.loading || codescan.loading || overdue.loading || recent.loading
  return { snapshot, loading, reload }
}
