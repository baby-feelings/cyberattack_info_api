import { describe, expect, it } from 'vitest'
import { ALERT_SEVERITY_CLASS, AUDIT_STATUS_VIEW } from './postureConfig'

describe('badge colors', () => {
  // 背景と文字が同じ色だと、記号（✓ など）が見えなくなる
  it('never use the same color for the text and the background', () => {
    const classes = [
      ...Object.values(AUDIT_STATUS_VIEW).map(view => view.cls), ...Object.values(ALERT_SEVERITY_CLASS),
    ]
    for (const cls of classes) {
      const tokens = cls.split(' ')
      const text = tokens.find(token => token.startsWith('text-'))?.slice('text-'.length)
      expect(tokens).not.toContain(`bg-${text}`)
    }
  })
})
