import { useCallback, useEffect, useRef, useState } from 'react'
import { fetchCrawlerLogs } from '../api/client'

// 新しいクロールが完了していないかを確認する間隔（ミリ秒）
const UPDATE_CHECK_INTERVAL_MS = 120000

// 表示中のデータより新しいクロールが完了したかを、定期的に確認する。
// バックグラウンドで自動更新はせず、ユーザーが更新ボタンを押すまで表示は変えない（知らせるだけ）。
// 呼び出し側は、データを取得したら markSeen を呼び、その時点の最新のクロールを基準にする。
export function useNewCrawlNotice(crawlerType: string) {
  const [newDataAvailable, setNewDataAvailable] = useState(false)
  // 表示中データの基準となる、最後に確認した最新クロールログID
  // （定期確認から常に最新値を読めるよう state ではなく ref で持つ）
  const lastSeenLogIdRef = useRef<number | null>(null)

  // 直近成功したクロールログの ID を取得する（取得失敗時は null）
  const fetchLatestLogId = useCallback(async (): Promise<number | null> => {
    try {
      const logs = await fetchCrawlerLogs({ crawlerType, status: 'success', limit: 1 })
      return logs[0]?.id ?? null
    } catch {
      return null
    }
  }, [crawlerType])

  const markSeen = useCallback(async () => {
    lastSeenLogIdRef.current = await fetchLatestLogId()
    setNewDataAvailable(false)
  }, [fetchLatestLogId])

  useEffect(() => {
    const interval = setInterval(async () => {
      const latestId = await fetchLatestLogId()
      if (
        latestId !== null
        && lastSeenLogIdRef.current !== null
        && latestId !== lastSeenLogIdRef.current
      ) {
        setNewDataAvailable(true)
      }
    }, UPDATE_CHECK_INTERVAL_MS)
    return () => clearInterval(interval)
  }, [fetchLatestLogId])

  return { newDataAvailable, markSeen }
}
