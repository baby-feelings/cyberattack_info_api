import { ShieldOff } from 'lucide-react'
import { EXCEPTION_STATUS_LABELS, type FindingExceptionSummary } from '../../api/exceptions'
import { formatNumericDate } from './dateFormat'
import { ExceptionForm } from './ExceptionForm'
import { useExceptionForm, type ExceptionFormState } from './useExceptionForm'

// 例外の状態を示す小さなタグ（一覧の行に出す）
export function ExceptionTag({ exception }: { exception: FindingExceptionSummary }) {
  return (
    <span
      title={`${EXCEPTION_STATUS_LABELS[exception.status]}: ${exception.reason}`}
      className="inline-flex items-center gap-0.5 px-1 py-0.5 rounded-ui text-[9px] font-bold bg-line/20 text-ink border border-line/40 whitespace-nowrap"
    >
      <ShieldOff size={8} />
      {EXCEPTION_STATUS_LABELS[exception.status]}
    </span>
  )
}

interface ExceptionControlProps {
  kind: 'dependency' | 'code'
  repo: string
  // 検知の同一性キー（一覧の `exception_key`）
  findingKey: string
  exception: FindingExceptionSummary | null | undefined
  // ログイン中のセッショントークン（無ければ、操作できない）
  authToken?: string
  // 登録・解除に成功したとき（一覧を読み直す）
  onChanged: () => void
}

// 検知ごとの「例外にする」（受容・誤検知・影響なし）と、「解除」の操作。
// 例外にした検知は、通知・「要対応」の件数・対応期限から外れる（一覧では確認できる）。
export function ExceptionControl({
  kind, repo, findingKey, exception, authToken, onChanged,
}: ExceptionControlProps) {
  const form = useExceptionForm({ kind, repo, findingKey, authToken, onChanged })

  // 認証なし（API キーの閲覧など）では、操作できない。有効な例外の表示だけを行う
  const canEdit = Boolean(authToken)

  if (exception) return <ExceptionRecord exception={exception} canEdit={canEdit} form={form} />

  if (!canEdit) return null

  if (!form.editing) {
    return (
      <button
        type="button"
        onClick={form.open}
        className="self-start text-[10px] text-ink-muted hover:text-ink underline"
      >
        例外にする
      </button>
    )
  }

  return <ExceptionForm form={form} />
}

// 登録済みの例外の内容と、解除の操作
function ExceptionRecord({ exception, canEdit, form }: {
  exception: FindingExceptionSummary
  canEdit: boolean
  form: ExceptionFormState
}) {
  return (
    <div role="group" aria-label="例外" className="flex flex-col gap-1 rounded-ui border border-line bg-surface/60 px-2 py-1.5">
      <div className="flex flex-wrap items-center gap-2">
        <ExceptionTag exception={exception} />
        {exception.expires_at && (
          <span className="text-[10px] text-ink-muted">期限 {formatNumericDate(exception.expires_at)}</span>
        )}
        <span className="text-[10px] text-ink-muted">承認者: {exception.approver}</span>
        {canEdit && (
          <button
            type="button"
            disabled={form.busy}
            onClick={() => form.revoke(exception.id)}
            className="ml-auto text-[10px] text-ink-muted hover:text-ink underline disabled:opacity-40"
          >
            解除
          </button>
        )}
      </div>
      <p className="text-ink-muted whitespace-pre-wrap">理由: {exception.reason}</p>
      {form.error && <p role="alert" className="text-[10px] text-sev-alert">{form.error}</p>}
    </div>
  )
}
