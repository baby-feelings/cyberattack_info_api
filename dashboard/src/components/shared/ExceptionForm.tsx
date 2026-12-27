import { EXCEPTION_STATUS_LABELS, type ExceptionStatus } from '../../api/exceptions'
import type { ExceptionFormState } from './useExceptionForm'

// 例外の登録の入力欄
export function ExceptionForm({ form }: { form: ExceptionFormState }) {
  const { status, reason, expiry, busy, error, changeStatus, setReason, setExpiry, submit, cancel } = form
  return (
    <form
      aria-label="例外の登録"
      onSubmit={submit}
      className="flex flex-col gap-2 rounded-ui border border-line bg-surface/60 p-2"
    >
      <div className="flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-1 text-[11px] text-ink-muted">
          状態
          <select
            value={status}
            onChange={e => changeStatus(e.target.value as ExceptionStatus)}
            className="rounded-ui bg-line border border-line px-1 py-0.5 text-[11px] text-ink"
          >
            {(Object.keys(EXCEPTION_STATUS_LABELS) as ExceptionStatus[]).map(s => (
              <option key={s} value={s}>{EXCEPTION_STATUS_LABELS[s]}</option>
            ))}
          </select>
        </label>
        <label className="flex items-center gap-1 text-[11px] text-ink-muted">
          期限{status === 'accepted' ? '（必須）' : '（任意）'}
          <input
            type="date"
            value={expiry}
            required={status === 'accepted'}
            onChange={e => setExpiry(e.target.value)}
            className="rounded-ui bg-line border border-line px-1 py-0.5 text-[11px] text-ink"
          />
        </label>
      </div>
      <label className="flex flex-col gap-1 text-[11px] text-ink-muted">
        理由（必須）
        <textarea
          value={reason}
          required
          maxLength={2000}
          rows={2}
          onChange={e => setReason(e.target.value)}
          placeholder="例: 修正版が公開されていない／到達できないコードのため"
          className="rounded-ui bg-line border border-line px-2 py-1 text-[11px] text-ink"
        />
      </label>
      {error && <p role="alert" className="text-[10px] text-sev-alert">{error}</p>}
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={busy || reason.trim() === ''}
          className="px-2 py-1 rounded-ui bg-line hover:bg-line text-[11px] text-ink disabled:opacity-40"
        >
          登録
        </button>
        <button
          type="button"
          onClick={cancel}
          className="px-2 py-1 rounded-ui text-[11px] text-ink-muted hover:text-ink"
        >
          キャンセル
        </button>
      </div>
    </form>
  )
}
