// 弱い暗号ルールの動作を固定するサンプル（`semgrep --test` が読む。実行はされない）。
void main() {
  final client = HttpClient();
  // ruleid: tls-verify-disabled-dart
  client.badCertificateCallback = (cert, host, port) => true;
  // ok: tls-verify-disabled-dart
  client.badCertificateCallback = (cert, host, port) => host == 'localhost';
}
