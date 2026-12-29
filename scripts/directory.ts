import assert from 'node:assert/strict'
import { createHash, createPublicKey, sign, verify, type KeyObject } from 'node:crypto'
import { lstatSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

const maxBytes = 1024 * 1024
const lifetimeMs = 30 * 24 * 60 * 60 * 1000
const identifier = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)+$/
const utf8 = new TextDecoder('utf-8', { fatal: true })

type Publisher = {
  publisherId: string
  keyId: string
  publicKey: string
  scopes: ('content' | 'plugin')[]
}

type Entries = { keys: Publisher[]; revoked: string[] }

function checkId(value: unknown): asserts value is string {
  assert(typeof value === 'string' && value.length <= 100 && identifier.test(value), '发布者或密钥 ID 格式错误')
}

export function publicPem(value: string): string {
  assert(typeof value === 'string' && value.startsWith('-----BEGIN PUBLIC KEY-----'), '需要 SPKI 公钥')
  const key = createPublicKey(value)
  assert.equal(key.asymmetricKeyType, 'ed25519', '需要 Ed25519 公钥')
  const pem = key.export({ type: 'spki', format: 'pem' }).toString()
  assert(value.replaceAll('\r\n', '\n').trimEnd() === pem.trimEnd(), '公钥应为单个标准 PEM 块')
  return pem
}

export function fingerprint(pem: string) {
  const der = createPublicKey(pem).export({ type: 'spki', format: 'der' })
  return createHash('sha256').update(der).digest('hex')
}

function readJSON(path: string) {
  const stat = lstatSync(path)
  assert(stat.isFile() && stat.size <= maxBytes, path + ' 应为 1 MiB 以内的普通文件')
  return parseFlatJSON(utf8.decode(readFileSync(path)), path)
}

function parseFlatJSON(text: string, path: string) {
  let value
  try {
    value = JSON.parse(text)
  } catch {
    throw new Error(path + ' JSON 格式错误')
  }
  // Both source records and transport envelopes are flat.
  const properties = text.match(/"(?:[^"\\]|\\.)*"\s*:/g) ?? []
  const expected = Array.isArray(value) ? 0 : Object.keys(value ?? {}).length
  assert(properties.length === expected, path + ' 存在重复字段或嵌套对象')
  return value
}

function readPublisher(path: string, filename: string): Publisher {
  const record = readJSON(path)
  const allowed = ['publisherId', 'keyId', 'publicKey', 'scopes']
  assert(record && Object.keys(record).every(field => allowed.includes(field)), path + ' 含额外字段')
  const { publisherId, keyId, publicKey, scopes = ['content'] } = record
  checkId(publisherId)
  checkId(keyId)
  assert.equal(filename, keyId + '.json', '文件名应与 keyId 一致')
  assert(Array.isArray(scopes) && scopes.length > 0 && new Set(scopes).size === scopes.length &&
    scopes.every(scope => scope === 'content' || scope === 'plugin'), path + ' 授权范围错误')
  return { publisherId, keyId, publicKey: publicPem(publicKey), scopes: scopes.sort() }
}

export function loadEntries(root: string): Entries {
  const folder = join(root, 'publishers')
  assert(lstatSync(folder).isDirectory(), '需要 publishers 目录')
  const keys: Publisher[] = []
  const seen = new Set<string>()
  for (const file of readdirSync(folder).sort()) {
    if (file === '.gitkeep') continue
    assert(file.endsWith('.json'), '需要 JSON 公钥文件 ' + file)
    const key = readPublisher(join(folder, file), file)
    assert(!seen.has(key.publicKey), file + ' 公钥已登记')
    seen.add(key.publicKey)
    keys.push(key)
  }
  const revoked = readJSON(join(root, 'revoked.json'))
  const ids = new Set(keys.map(key => key.keyId))
  assert(Array.isArray(revoked) && revoked.every(id => ids.has(id)), '撤销列表应包含已登记的 keyId')
  assert.equal(new Set(revoked).size, revoked.length, '撤销列表存在重复记录')
  return { keys, revoked: revoked.sort() }
}

export function checkHistory(previous: Entries, current: Entries) {
  const keys = new Map(current.keys.map(key => [key.keyId, key]))
  for (const key of previous.keys) {
    assert.deepEqual(keys.get(key.keyId), key, key.keyId + ' 已登记，轮换时请新增密钥')
  }
  const revoked = new Set(current.revoked)
  for (const id of previous.revoked) assert(revoked.has(id), id + ' 的撤销记录应持续保留')
}

export function build(entries: Entries, revision: number, expiresAt: number) {
  assert(Number.isSafeInteger(revision) && revision > 0, 'revision 应为正安全整数')
  assert(Number.isSafeInteger(expiresAt) && expiresAt > Date.now(), '目录已过期或时间格式错误')
  const data = { format: 'desket-publisher-directory', version: 1, revision, expiresAt, ...entries }
  const payload = Buffer.from(JSON.stringify(data) + '\n')
  assert(payload.length <= maxBytes, '目录超过客户端 1 MiB 上限')
  return payload
}

function checkRoot(entries: Entries, keyId: string, pem: string) {
  checkId(keyId)
  assert(entries.keys.every(key => key.keyId !== keyId && key.publicKey !== pem), '目录签名密钥应独立于发布者密钥')
}

export function signDirectory(entries: Entries, revision: number, keyId: string, secret: KeyObject) {
  assert(secret.type === 'private' && secret.asymmetricKeyType === 'ed25519', '需要 Ed25519 目录签名私钥')
  const pem = createPublicKey(secret).export({ type: 'spki', format: 'pem' }).toString()
  checkRoot(entries, keyId, pem)
  const payload = build(entries, revision, Date.now() + lifetimeMs)
  const signature = sign(null, payload, secret).toString('base64')
  return { keyId, payload: payload.toString('base64'), signature }
}

function decode(value: string, limit: number) {
  assert(typeof value === 'string' && value.length <= Math.ceil(limit / 3) * 4, 'Base64 字段格式或长度错误')
  const bytes = Buffer.from(value, 'base64')
  assert(bytes.length <= limit && bytes.toString('base64') === value, '需要标准 Base64')
  return bytes
}

// Release verification binds the signed bytes to the reviewed checkout as well as the pinned root.
export function verifyDirectory(entries: Entries, file: string, keyId: string, root: string, minimumRevision: number) {
  const catalog = parseFlatJSON(file, 'registry.json')
  assert.deepEqual(Object.keys(catalog).sort(), ['keyId', 'payload', 'signature'], '目录信封字段错误')
  const pem = publicPem(root)
  checkRoot(entries, keyId, pem)
  assert.equal(catalog.keyId, keyId, '目录签名者与指定根密钥不符')
  const payload = decode(catalog.payload, maxBytes)
  const signature = decode(catalog.signature, 64)
  assert(signature.length === 64 && verify(null, payload, pem, signature), '目录签名错误')
  const { revision, expiresAt } = JSON.parse(utf8.decode(payload))
  assert(Number.isSafeInteger(minimumRevision) && minimumRevision >= 0 && revision >= minimumRevision, '目录版本低于下限')
  assert(payload.equals(build(entries, revision, expiresAt)), '目录内容与当前审核记录不一致')
  return { revision, expiresAt }
}
