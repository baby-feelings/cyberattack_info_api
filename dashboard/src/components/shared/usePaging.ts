import { useState } from 'react'

// 一覧のページ番号。絞り込みなどの条件を変えたら、1 ページ目に戻す
export function usePaging() {
  const [page, setPage] = useState(1)
  const resetPage = () => setPage(1)
  // 条件を変える関数に、「1 ページ目に戻す」を足す
  const resettingPage = <A extends unknown[]>(change: (...args: A) => void) => (...args: A) => {
    change(...args)
    resetPage()
  }
  return { page, setPage, resetPage, resettingPage }
}
