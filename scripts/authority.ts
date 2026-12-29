import assert from 'node:assert/strict'
import { createHash, createPublicKey, sign, verify, type KeyObject } from 'node:crypto'
import { decode, fingerprint, publicPem, type Entries } from './directory'

const yearMs = 365 * 86_400_000
const maxSteps = 512
const threshold = 2
const format = 'desket-authority'

type Change = { role: 'root'; threshold: 2; keys: string[] } |
  { role: 'directory'; publicKey: string; expiresAt: number }
type Header = { format: string; version: number; sequence: number; previous: string; issuedAt: number }
type Approval = { keyId: string; signature: string }
export type Proposal = { payload: string; signatures: Approval[] }
export type Grant = { digest: string; publicKey: string; issuedAt: number; expiresAt: number }
export type Authority = {
  roots: string[]
  grant?: Grant
  digests: string[]
  issuedAt: number
  used: Set<string>
}

export function digest(bytes: Buffer) {
  return createHash('sha256').update(bytes).digest('hex')
}

export function keyId(pem: string) {
  return 'ed25519.' + fingerprint(pem)
}

export function head(state: Authority) {
  return state.digests.at(-1) ?? ''
}

function encode(data: Header & Change) {
  return Buffer.from(JSON.stringify(data) + '\n')
}

// Reconstruct the exact signed representation, including field order and the final LF.
function change(state: Authority, keys: string[], issuedAt: number): Header & Change {
  assert(Number.isSafeInteger(issuedAt) && issuedAt >= state.issuedAt && issuedAt > 0 && issuedAt <= Date.now(), '授权时间错误')
  const header = { format, version: 1, sequence: state.digests.length + 1, previous: head(state), issuedAt }
  assert(header.sequence <= maxSteps, '授权历史长度超限')
  const pems = keys.map(publicPem).sort()
  if (pems.length === 3) {
    assert(new Set(pems).size === 3, '根密钥应相互独立')
    for (const pem of pems) {
      assert(!state.used.has(pem) || state.roots.includes(pem), '密钥已退役或已有其他用途')
    }
    assert(pems.some(pem => !state.roots.includes(pem)), '轮换需要新根密钥')
    return { ...header, role: 'root', threshold, keys: pems }
  }
  assert(state.roots.length === 3 && pems.length === 1, '需要三把根公钥或一把目录公钥')
  const [publicKey] = pems
  assert(!state.used.has(publicKey) || state.grant?.publicKey === publicKey, '目录密钥已退役或已有其他用途')
  return { ...header, role: 'directory', publicKey, expiresAt: issuedAt + yearMs }
}

export function propose(state: Authority, keys: string[]): Proposal {
  const payload = encode(change(state, keys, Date.now()))
  return { payload: payload.toString('base64'), signatures: [] }
}

export function inspect(state: Authority, proposal: Proposal, complete = false) {
  assert.deepEqual(Object.keys(proposal).sort(), ['payload', 'signatures'], '授权信封字段错误')
  const bytes = decode(proposal.payload, 8192)
  const input = JSON.parse(bytes.toString('utf8'))
  const keys = input.role === 'root' ? input.keys : [input.publicKey]
  assert(Array.isArray(keys), '授权公钥格式错误')
  const data = change(state, keys, input.issuedAt)
  assert(bytes.equals(encode(data)), '授权记录的格式、序号或前序摘要错误')
  const next = data.role === 'root' ? data.keys : state.roots
  const eligible = new Map([...state.roots, ...next].map(pem => [keyId(pem), pem]))
  const signed = new Set<string>()
  assert(Array.isArray(proposal.signatures) && proposal.signatures.length <= eligible.size, '签名列表长度错误')
  for (const entry of proposal.signatures) {
    assert.deepEqual(Object.keys(entry).sort(), ['keyId', 'signature'], '根签名字段错误')
    const pem = eligible.get(entry.keyId)
    assert(pem && !signed.has(entry.keyId), '根签名重复或来源未知')
    const signature = decode(entry.signature, 64)
    assert(signature.length === 64 && verify(null, bytes, pem, signature), '根签名错误')
    signed.add(entry.keyId)
  }
  if (complete) {
    for (const group of [state.roots, next]) {
      if (group.length) assert(group.filter(pem => signed.has(keyId(pem))).length >= threshold, '根签名未达 2/3 阈值')
    }
  }
  return { data, bytes, digest: digest(bytes), eligible, signed }
}

export function approve(state: Authority, proposal: Proposal, expectedDigest: string, secret: KeyObject): Proposal {
  const review = inspect(state, proposal)
  assert.equal(review.digest, expectedDigest, '请核对待签内容摘要')
  const pem = createPublicKey(secret).export({ type: 'spki', format: 'pem' }).toString()
  const id = keyId(pem)
  assert(review.eligible.has(id) && !review.signed.has(id), '需要另一把符合条件的根密钥')
  const signature = sign(null, review.bytes, secret).toString('base64')
  return { payload: proposal.payload, signatures: [...proposal.signatures, { keyId: id, signature }] }
}

// Replaying a chain verifies even expired grants. Only the final grant can authorize a live directory.
export function replay(history: Proposal[], pin?: string): Authority {
  assert(Array.isArray(history) && history.length <= maxSteps, '授权历史格式错误')
  const state: Authority = { roots: [], digests: [], issuedAt: 0, used: new Set() }
  for (const proposal of history) {
    const { data, digest } = inspect(state, proposal, true)
    state.digests.push(digest)
    state.issuedAt = data.issuedAt
    if (data.role === 'root') {
      state.roots = data.keys
      for (const pem of data.keys) state.used.add(pem)
      state.grant = undefined
    } else {
      state.used.add(data.publicKey)
      state.grant = { digest, publicKey: data.publicKey, issuedAt: data.issuedAt, expiresAt: data.expiresAt }
    }
  }
  if (pin !== undefined) assert(pin.length === 64 && state.digests.includes(pin), '授权历史与预置摘要不匹配')
  return state
}

export function checkRoles(state: Authority, entries: Entries) {
  const reserved = new Set(Array.from(state.used, keyId))
  for (const key of entries.keys) {
    assert(!state.used.has(key.publicKey) && !reserved.has(key.keyId), '发布者密钥与授权历史冲突')
  }
}
