import { afterEach, beforeEach, expect, test } from 'bun:test'
import { generateKeyPairSync, sign } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { build, checkHistory, loadEntries, signDirectory, verifyDirectory } from '../scripts/directory'

function pair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  return { pem: publicKey.export({ format: 'pem', type: 'spki' }).toString(), privateKey }
}

const root = pair()
const author = pair()
const record = { publisherId: 'example.author', keyId: 'example.key', publicKey: author.pem }
const rootId = 'example.root'
let folder: string

function writeKey(key: typeof record, scopes?: string[]) {
  writeFileSync(join(folder, 'publishers', key.keyId + '.json'), JSON.stringify({ ...key, scopes }))
}

beforeEach(() => {
  folder = mkdtempSync(join(tmpdir(), 'desket-trust-'))
  mkdirSync(join(folder, 'publishers'))
  writeFileSync(join(folder, 'revoked.json'), '[]')
  writeKey(record)
})

afterEach(() => rmSync(folder, { recursive: true, force: true }))

test('author kit records default to content and preserve revoked fingerprints', () => {
  writeKey({ ...record, keyId: 'example.addon', publicKey: pair().pem }, ['plugin'])
  writeFileSync(join(folder, 'revoked.json'), JSON.stringify([record.keyId]))
  const entries = loadEntries(folder)
  expect(entries.keys.map(key => key.scopes)).toEqual([['plugin'], ['content']])
  expect(entries.keys[1].publicKey).toBe(author.pem)
  expect(entries.revoked).toEqual([record.keyId])
})

test('rejects duplicate fields, ambiguous scope, private material and key aliases', () => {
  writeFileSync(join(folder, 'publishers', record.keyId + '.json'), '{"scopes":["plugin"],"scopes":["content"]}')
  expect(() => loadEntries(folder)).toThrow(/重复字段/)
  writeKey(record, ['admin'])
  expect(() => loadEntries(folder)).toThrow(/授权范围/)
  writeKey({ ...record, publicKey: '-----BEGIN PRIVATE KEY-----' })
  expect(() => loadEntries(folder)).toThrow(/SPKI/)
  writeKey(record)
  writeKey({ ...record, keyId: 'example.alias' })
  expect(() => loadEntries(folder)).toThrow(/已登记/)
})

test('history preserves key bindings, scopes and revocations', () => {
  const initial = loadEntries(folder)
  writeKey(record, ['plugin'])
  expect(() => checkHistory(initial, loadEntries(folder))).toThrow()
  writeKey({ ...record, publicKey: pair().pem })
  expect(() => checkHistory(initial, loadEntries(folder))).toThrow()
  writeKey(record)
  writeFileSync(join(folder, 'revoked.json'), '["example.unknown"]')
  expect(() => loadEntries(folder)).toThrow()
  writeFileSync(join(folder, 'revoked.json'), JSON.stringify([record.keyId]))
  const revoked = loadEntries(folder)
  checkHistory(initial, revoked)
  expect(() => checkHistory(revoked, initial)).toThrow()
})

test('signatures bind the reviewed bytes, expected root and revision floor', () => {
  const entries = loadEntries(folder)
  const catalog = signDirectory(entries, 4, rootId, root.privateKey)
  const file = JSON.stringify(catalog)
  const payload = Buffer.from(catalog.payload, 'base64')
  expect(JSON.parse(payload.toString()).format).toBe('desket-publisher-directory')
  expect(verifyDirectory(entries, file, rootId, root.pem, 4).revision).toBe(4)
  const duplicate = '{"keyId":"other.root",' + file.slice(1)
  expect(() => verifyDirectory(entries, duplicate, rootId, root.pem, 4)).toThrow(/重复字段/)
  expect(() => verifyDirectory(entries, file, rootId, root.pem, 5)).toThrow(/版本/)
  expect(() => verifyDirectory(entries, file, rootId, pair().pem, 4)).toThrow(/签名/)
  expect(() => verifyDirectory(entries, file, 'another.root', root.pem, 4)).toThrow()
  expect(() => signDirectory(entries, 5, rootId, author.privateKey)).toThrow(/独立/)
  expect(() => verifyDirectory({ keys: [], revoked: [] }, file, rootId, root.pem, 4)).toThrow(/审核记录/)
  payload[0] ^= 1
  const tampered = JSON.stringify({ ...catalog, payload: payload.toString('base64') })
  expect(() => verifyDirectory(entries, tampered, rootId, root.pem, 4)).toThrow(/签名/)
})

test('a valid signature cannot extend the directory lifetime', () => {
  const entries = loadEntries(folder)
  const data = JSON.parse(build(entries, 2, Date.now() + 60_000).toString())
  const expired = Buffer.from(JSON.stringify({ ...data, expiresAt: 1 }) + '\n')
  const file = JSON.stringify({
    keyId: rootId, payload: expired.toString('base64'),
    signature: sign(null, expired, root.privateKey).toString('base64'),
  })
  expect(() => verifyDirectory(entries, file, rootId, root.pem, 2)).toThrow(/过期/)
})
