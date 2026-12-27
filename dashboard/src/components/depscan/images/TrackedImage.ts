import type { RepoImageOut } from '../../../api/client'
import { IMAGE_STATE_BADGE, RUNNING_STATE_BADGE } from './imagesConfig'

// 監視している Docker イメージ 1 件。対応が要るかを自分で答える。不変。
// どの状態を対応の対象にするかは、表示の設定（imagesConfig の needsAction）が決める
export class TrackedImage {
  readonly record: RepoImageOut

  constructor(record: RepoImageOut) {
    this.record = record
  }

  // 宣言の版が古い、または、稼働中が宣言と違う（動いていない・報告が届かないを含む）
  get needsAction(): boolean {
    return IMAGE_STATE_BADGE[this.record.state].needsAction || this.runningDiffers
  }

  private get runningDiffers(): boolean {
    const running = this.record.running_state
    return !!running && RUNNING_STATE_BADGE[running].needsAction
  }

  // 対応が要る件数（1 つのイメージは、理由が複数でも 1 件）
  static countNeedingAction(records: readonly RepoImageOut[]): number {
    return records.filter((record) => new TrackedImage(record).needsAction).length
  }
}
