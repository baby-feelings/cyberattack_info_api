import { describe, expect, it } from 'vitest'
import { ThreatSnapshot } from './ThreatSnapshot'
import type { CodescanStatsResponse, DepscanStatsResponse, VulnerabilityOut } from '../../api/client'

const dep = (sev: Record<string, number>, exploited = 0): DepscanStatsResponse => ({
  total: Object.values(sev).reduce((a, b) => a + b, 0), repos: [],
  severities: Object.entries(sev).map(([severity, count]) => ({ severity, count })),
  exploited_count: exploited,
})
const code = (sev: Record<string, number>): CodescanStatsResponse => ({
  total: Object.values(sev).reduce((a, b) => a + b, 0), excepted_total: 0, repos: [],
  severities: Object.entries(sev).map(([severity, count]) => ({ severity, count })),
})
const kev = (id: string, date: string): VulnerabilityOut => ({
  cve_id: id, vendor_project: 'V', product: 'P', vulnerability_name: `n-${id}`, description: 'd',
  required_action: null, date_added: date, epss_score: null,
}) as VulnerabilityOut

describe('ThreatSnapshot.ladder', () => {
  it('重要度を 4 段に集める（情報・警告・重大・悪用確認済み）', () => {
    const snap = new ThreatSnapshot({
      depscan: dep({ CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4 }, 1),
      codescan: code({ ERROR: 5, WARNING: 6, INFO: 7 }), overdue: 0, recent: [],
    })
    const counts = Object.fromEntries(snap.ladder().map((b) => [b.key, b.count]))
    expect(counts).toEqual({ info: 11, notice: 9, alert: 8, exploited: 1 })
    expect(snap.ladder().map((b) => b.label)).toEqual(['情報', '警告', '重大', '悪用確認済み'])
  })

  it('取得できなかった側があれば、その段は null（0 と区別する）', () => {
    const snap = new ThreatSnapshot({ depscan: null, codescan: code({ ERROR: 1 }), overdue: 0, recent: [] })
    const counts = Object.fromEntries(snap.ladder().map((b) => [b.key, b.count]))
    expect(counts.alert).toBeNull()
    expect(counts.exploited).toBeNull()
  })

  it('古い API で exploited_count が無ければ 0 とする', () => {
    const stats = { ...dep({ LOW: 1 }) } as Partial<DepscanStatsResponse>
    delete stats.exploited_count
    const snap = new ThreatSnapshot({
      depscan: stats as DepscanStatsResponse, codescan: code({}), overdue: 0, recent: [],
    })
    expect(snap.ladder().find((b) => b.key === 'exploited')?.count).toBe(0)
  })
})

describe('ThreatSnapshot.forecast', () => {
  it('重大（依存の CRITICAL・HIGH＋コードの ERROR）と期限切れの合計を数える', () => {
    const snap = new ThreatSnapshot({
      depscan: dep({ CRITICAL: 1, HIGH: 1, LOW: 9 }), codescan: code({ ERROR: 2, INFO: 9 }), overdue: 3, recent: [],
    })
    expect(snap.forecast().total).toBe(7)
    expect(snap.forecast().tone).toBe('attention')
  })

  it('取得できない出所があれば、不明として渡す', () => {
    const snap = new ThreatSnapshot({ depscan: dep({}), codescan: null, overdue: null, recent: [] })
    const f = snap.forecast()
    expect(f.hasUnknown).toBe(true)
    expect(f.tone).toBe('unknown')
  })

  it('すべて 0 件なら ok', () => {
    const snap = new ThreatSnapshot({ depscan: dep({ LOW: 2 }), codescan: code({}), overdue: 0, recent: [] })
    expect(snap.forecast().tone).toBe('ok')
  })
})

describe('ThreatSnapshot.threats', () => {
  it('新しい順に、上限の件数だけ返す', () => {
    const recent = ['2026-12-01', '2026-12-05', '2026-12-03', '2026-12-04', '2026-12-02', '2026-12-06']
      .map((d, i) => kev(`CVE-${i}`, d))
    const threats = new ThreatSnapshot({ depscan: null, codescan: null, overdue: null, recent }).threats()
    expect(threats?.map((t) => t.date_added)).toEqual(
      ['2026-12-06', '2026-12-05', '2026-12-04', '2026-12-03', '2026-12-02'])
  })

  it('取得できなければ null（0 件とは区別する）', () => {
    expect(new ThreatSnapshot({ depscan: null, codescan: null, overdue: null, recent: null }).threats()).toBeNull()
  })
})

describe('ThreatSnapshot.sharedMetrics', () => {
  it('概要の指標へ渡す値（未解決・期限超過・コードの未解決）を返す', () => {
    const snap = new ThreatSnapshot({
      depscan: dep({ HIGH: 2, LOW: 1 }), codescan: code({ ERROR: 4 }), overdue: 3, recent: [],
    })
    expect(snap.sharedMetrics()).toEqual({ 'dep-open': 3, 'dep-overdue': 3, 'code-open': 4 })
  })

  it('取得できなかった出所は null（不明）', () => {
    const snap = new ThreatSnapshot({ depscan: null, codescan: null, overdue: null, recent: null })
    expect(snap.sharedMetrics()).toEqual({ 'dep-open': null, 'dep-overdue': null, 'code-open': null })
  })
})
