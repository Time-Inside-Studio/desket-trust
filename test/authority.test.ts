import { expect, setSystemTime, test } from 'bun:test'
import { generateKeyPairSync, sign } from 'node:crypto'
import { approve, head, inspect, propose, replay, type Proposal } from '../scripts/authority'
import { accept, advance, issue } from '../scripts/release'
import { lifetimeMs } from '../scripts/directory'

function pair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  return { pem: publicKey.export({ format: 'pem', type: 'spki' }).toString(), privateKey }
}

type Pair = ReturnType<typeof pair>
const [a, b, c, d, e, f, oldSigner, newSigner] = Array.from({ length: 8 }, pair)
const entries = { keys: [], revoked: [] }

function append(history: Proposal[], keys: Pair[], signers: Pair[]) {
  const state = replay(history)
  let draft = propose(state, keys.map(key => key.pem))
  const { digest } = inspect(state, draft)
  for (const signer of signers) draft = approve(state, draft, digest, signer.privateKey)
  inspect(state, draft, true)
  return [...history, draft]
}

const roots = append([], [a, b, c], [a, b])
const pin = head(replay(roots))
const history = append(roots, [oldSigner], [a, c])
const initial = advance(history, pin)

function directory(update: ReturnType<typeof advance>, key: Pair, revision = 1) {
  return JSON.stringify(issue(update.state, entries, revision, key.privateKey))
}

test('bootstrap requires a trusted pin and independent approvals over the exact proposal', () => {
  const state = replay([])
  const draft = propose(state, [a.pem, b.pem, c.pem])
  const { digest } = inspect(state, draft)
  expect(() => approve(state, draft, 'invalid', a.privateKey)).toThrow(/摘要/)
  const one = approve(state, draft, digest, a.privateKey)
  expect(() => replay([one])).toThrow(/阈值/)
  expect(() => replay([{ ...one, signatures: [...one.signatures, ...one.signatures] }])).toThrow(/重复/)
  expect(() => propose(state, [a.pem, b.pem, b.pem])).toThrow(/独立/)
  expect(() => advance(history, '0'.repeat(64))).toThrow(/预置/)
  expect(() => replay([history[1]])).toThrow()
  const changed = propose(state, [a.pem, b.pem, d.pem])
  expect(() => replay([{ ...changed, signatures: roots[0].signatures }])).toThrow(/根签名错误/)
})

test('loss of root A: B and C recover with D, and the old grant stops immediately', () => {
  const prior = accept(initial, directory(initial, oldSigner, 9)).checkpoint
  const rotated = append(history, [b, c, d], [b, c])
  const suspended = advance(rotated, pin, prior)
  expect(() => accept(suspended, directory(initial, oldSigner, 10))).toThrow(/授权/)
  expect(() => append(rotated, [oldSigner], [b, c])).toThrow(/退役/)
  expect(() => append(rotated, [a], [b, c])).toThrow(/退役/)
  expect(() => append(rotated, [newSigner], [a, b])).toThrow()
  const recovered = append(rotated, [newSigner], [b, d])
  const current = advance(recovered, pin, prior)
  expect(accept(current, directory(current, newSigner)).checkpoint.revision).toBe(1)
  expect(() => advance(history, pin, current.checkpoint)).toThrow(/回滚/)
})

test('a full root replacement independently satisfies both thresholds', () => {
  expect(() => append(history, [d, e, f], [a, b, d])).toThrow(/阈值/)
  expect(() => append(history, [d, e, f], [a, d, e])).toThrow(/阈值/)
  const next = append(history, [d, e, f], [a, b, d, e])
  expect(replay(next, pin).roots).toEqual([d.pem, e.pem, f.pem].sort())
})

test('compromised directory key: a new delegation recovers from a poisoned revision floor', () => {
  const poisoned = directory(initial, oldSigner, Number.MAX_SAFE_INTEGER)
  const prior = accept(initial, poisoned).checkpoint
  const replaced = append(history, [newSigner], [a, c])
  const update = advance(replaced, pin, prior)
  expect(() => accept(update, poisoned)).toThrow()
  expect(() => issue(update.state, entries, 2, oldSigner.privateKey)).toThrow()
  const fresh = directory(update, newSigner)
  expect(accept(update, fresh).checkpoint.revision).toBe(1)
  expect(() => append(replaced, [oldSigner], [a, c])).toThrow(/退役/)
  const fork = append(history, [pair()], [b, c])
  expect(() => advance(fork, pin, update.checkpoint)).toThrow(/分叉/)
})

test('renewing the same key binds directories to the new authorization, with rollback and fork checks', () => {
  const old = directory(initial, oldSigner, 15)
  const renewed = append(history, [oldSigner], [b, c])
  const update = advance(renewed, pin, accept(initial, old).checkpoint)
  expect(() => accept(update, old)).toThrow(/代次/)
  const file = directory(update, oldSigner, 2)
  const prior = accept(update, file).checkpoint
  const next = advance(renewed, pin, prior)
  expect(accept(next, file).checkpoint).toEqual(prior)
  expect(() => accept(next, directory(next, oldSigner, 1))).toThrow(/版本/)
  const author = { publisherId: 'test.author', keyId: 'test.key', publicKey: f.pem, scopes: ['content' as const] }
  const conflict = issue(next.state, { keys: [author], revoked: [] }, 2, oldSigner.privateKey)
  expect(() => accept(next, JSON.stringify(conflict))).toThrow(/同版本/)
  author.publicKey = a.pem
  expect(() => issue(next.state, { keys: [author], revoked: [] }, 3, oldSigner.privateKey)).toThrow(/冲突/)
})

test('directory signer cannot extend the authorized lifetime', () => {
  const file = JSON.parse(directory(initial, oldSigner))
  const data = JSON.parse(Buffer.from(file.payload, 'base64').toString())
  data.expiresAt = data.issuedAt + lifetimeMs + 1
  const bytes = Buffer.from(JSON.stringify(data) + '\n')
  file.payload = bytes.toString('base64')
  file.signature = sign(null, bytes, oldSigner.privateKey).toString('base64')
  expect(() => accept(initial, JSON.stringify(file))).toThrow(/期限/)
})

test('expiry suspends the signer while an offline client can follow the renewal history', () => {
  const first = initial.state.grant!
  try {
    setSystemTime(first.expiresAt - 60_000)
    const file = directory(initial, oldSigner)
    expect(accept(initial, file).expiresAt).toBe(first.expiresAt)
    setSystemTime(first.expiresAt + 1)
    expect(() => accept(initial, file)).toThrow(/授权/)
    expect(() => directory(initial, oldSigner)).toThrow(/授权/)
    const renewed = append(history, [newSigner], [a, b])
    const current = advance(renewed, pin)
    expect(accept(current, directory(current, newSigner)).checkpoint.revision).toBe(1)
  } finally {
    setSystemTime()
  }
})
