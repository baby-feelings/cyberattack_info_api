import { describe, expect, it } from 'vitest'
import { formatNumericDate, formatRowDate, formatTime } from './dateFormat'

describe('dateFormat', () => {
  it('formats dates and times in Japanese', () => {
    expect(formatRowDate('2026-12-24T12:00:00')).toBe('2026年12月24日')
    expect(formatNumericDate('2026-12-24T12:00:00')).toBe('2026/12/24')
    expect(formatTime(new Date(2026, 11, 24, 7, 4, 35))).toBe('7:04:35')
  })
})
