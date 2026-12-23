import { describe, expect, it } from 'vitest'
import { SEVERITY_CLS, SEVERITY_COLORS } from './severityStyle'

describe('severityStyle', () => {
  it('defines a class and a chart color for every known severity', () => {
    for (const severity of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']) {
      expect(SEVERITY_CLS[severity]).toBeTruthy()
      expect(SEVERITY_COLORS[severity]).toBeTruthy()
    }
    expect(SEVERITY_COLORS['N/A']).toBeTruthy()
  })
})
