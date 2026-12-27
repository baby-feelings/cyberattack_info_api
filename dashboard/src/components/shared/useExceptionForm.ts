import { useState } from 'react'
import { createException, revokeException, type ExceptionStatus } from '../../api/exceptions'

// 受容の期限の既定（登録日から何日後か）。長すぎる放置を避けるため、短めにしている
const DEFAULT_EXPIRY_DAYS = 90

// <input type="date"> の値（YYYY-MM-DD）。ローカルの日付で、N 日後を返す
function dateAfterDays(days: number): string {
  const d = new Date()
  d.setDate(d.getDate() + days)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

// 日付（YYYY-MM-DD）の終わりを、UTC の ISO 8601 にする（その日いっぱいを期限にする）
function endOfDayIso(date: string): string {
  return `${date}T23:59:59Z`
}

// 例外の登録・解除の、入力内容と実行状態。入力欄を閉じても、入力内容は残す
export function useExceptionForm({ kind, repo, findingKey, authToken, onChanged }: {
  kind: 'dependency' | 'code'
  repo: string
  findingKey: string
  authToken?: string
  onChanged: () => void
}) {
  const [editing, setEditing] = useState(false)
  const [status, setStatus] = useState<ExceptionStatus>('accepted')
  const [reason, setReason] = useState('')
  const [expiry, setExpiry] = useState(() => dateAfterDays(DEFAULT_EXPIRY_DAYS))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function run(action: () => Promise<void>) {
    setBusy(true)
    setError(null)
    try {
      await action()
      setEditing(false)
      setReason('')
      onChanged()
    } catch (e) {
      setError(e instanceof Error ? e.message : '操作に失敗しました')
    } finally {
      setBusy(false)
    }
  }

  function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!authToken) return
    run(() => createException(authToken, {
      kind, repo_full_name: repo, finding_key: findingKey, status, reason,
      expires_at: expiry ? endOfDayIso(expiry) : null,
    }))
  }

  function changeStatus(next: ExceptionStatus) {
    setStatus(next)
    // 受容は期限が必須（既定を入れる）。誤検知・影響なしは、期限なしを既定にする
    setExpiry(next === 'accepted' ? dateAfterDays(DEFAULT_EXPIRY_DAYS) : '')
  }

  function open() {
    setEditing(true)
  }

  function cancel() {
    setEditing(false)
    setError(null)
  }

  function revoke(exceptionId: number) {
    if (authToken) run(() => revokeException(authToken, exceptionId))
  }

  return {
    editing, status, reason, expiry, busy, error,
    changeStatus, setReason, setExpiry, open, cancel, submit, revoke,
  }
}

export type ExceptionFormState = ReturnType<typeof useExceptionForm>
