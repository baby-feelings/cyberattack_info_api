// 「最初の 1 回だけ」を、ブラウザのセッションの間、覚えておく（動きを 1 度だけ出すため）。
// 保存先が使えないときは、動きを出さない側（false）に倒す。
export class OnceFlag {
  private readonly storageKey: string

  constructor(storageKey: string) {
    this.storageKey = storageKey
  }

  // 最初の 1 回だけ true を返し、以降は false
  consume(): boolean {
    try {
      if (sessionStorage.getItem(this.storageKey) !== null) return false
      sessionStorage.setItem(this.storageKey, '1')
      return true
    } catch {
      return false
    }
  }
}
