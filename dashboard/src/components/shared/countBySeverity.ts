// 統計（重要度ごとの件数）から、指定した重要度の件数を取り出す。取得前・該当なしは 0
export function countBySeverity(
  severities: readonly { severity: string; count: number }[] | undefined, severity: string,
): number {
  return severities?.find(s => s.severity === severity)?.count ?? 0
}
