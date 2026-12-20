// 弱い暗号ルールの動作を固定するサンプル（`semgrep --test` が読む。実行はされない）。
const crypto = require('crypto')

// ruleid: weak-hash-js
crypto.createHash('md5')
// ruleid: weak-hash-js
crypto.createHash('sha1')
// ok: weak-hash-js
crypto.createHash('sha256')

// ruleid: weak-cipher-js
crypto.createCipheriv('des-ede3-cbc', key, iv)
// ok: weak-cipher-js
crypto.createCipheriv('aes-256-gcm', key, iv)

// ruleid: ecb-mode-js
crypto.createCipheriv('aes-128-ecb', key, null)
// ok: ecb-mode-js
crypto.createCipheriv('aes-256-gcm', key, iv)

// ruleid: short-rsa-key-js
crypto.generateKeyPairSync('rsa', { modulusLength: 1024 })
// ok: short-rsa-key-js
crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })

// ruleid: tls-verify-disabled-js
const agent = new https.Agent({ rejectUnauthorized: false })
// ruleid: tls-verify-disabled-js
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'
// ok: tls-verify-disabled-js
const safeAgent = new https.Agent({ rejectUnauthorized: true })

// ruleid: static-iv-js
crypto.createCipheriv('aes-256-cbc', key, '0123456789abcdef')
// ok: static-iv-js
crypto.createCipheriv('aes-256-cbc', key, crypto.randomBytes(16))

// ruleid: weak-random-js
const sessionToken = Math.random().toString(36)
// ok: weak-random-js
const jitterMs = Math.random() * 100
