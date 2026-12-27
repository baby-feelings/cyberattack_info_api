import { useCallback, useState } from 'react'
import { fetchSlaReport, type OperatingStatus } from '../../../api/client'
import { useFetched } from '../../../hooks/useFetched'
import { useReloadKey } from '../../../hooks/useReloadKey'

// 対応状況（SLA）の取得と、運用状態の切り替え。画面（SlaPanel）は、結果を描くだけにする
export function useSlaReport(authToken?: string) {
  const [operating, setOperating] = useState<OperatingStatus>('active')
  const [reloadKey, reload] = useReloadKey()
  const { data, loading, error } = useFetched(
    useCallback(() => fetchSlaReport(authToken, operating), [authToken, operating]), reloadKey,
  )
  // report が null で loading でなければ、取得に失敗している
  const report = loading || error !== undefined ? null : data
  return { operating, setOperating, loading, report, reload }
}
