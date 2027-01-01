import type { Page } from '@playwright/test'

// GitHubログイン済みのセッションを localStorage に仕込む
// （キー名は src/hooks/useGithubSession.ts と同じ。DEPSCAN/CODESCAN/設定で共有される）
export async function seedSession(
  page: Page, session: { token?: string; username?: string } = {},
) {
  const { token = 'test-session-token', username = 'octocat' } = session
  await page.addInitScript(([t, u]) => {
    localStorage.setItem('depscan_session_token', t)
    localStorage.setItem('depscan_session_user', u)
  }, [token, username])
}
