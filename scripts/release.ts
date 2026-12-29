import assert from 'node:assert/strict'
import { createPublicKey, type KeyObject } from 'node:crypto'
import { checkRoles, digest, head, keyId, replay, type Authority, type Proposal } from './authority'
import { openDirectory, signDirectory, type Entries } from './directory'

export type Checkpoint = { sequence: number; head: string; revision: number; directory: string }

function active(state: Authority) {
  assert(state.grant && state.grant.expiresAt > Date.now(), '需要有效的目录签名授权')
  return state.grant
}

export function issue(state: Authority, entries: Entries, revision: number, secret: KeyObject) {
  const grant = active(state)
  const pem = createPublicKey(secret).export({ type: 'spki', format: 'pem' }).toString()
  assert(pem === grant.publicKey, '签发密钥与当前授权不符')
  checkRoles(state, entries)
  return signDirectory(entries, revision, keyId(pem), secret, grant)
}

// Persist an authenticated rotation before consuming the separately distributed registry.
// A missing or damaged registry must not restore an old signer's authority.
export function advance(history: Proposal[], pin: string, previous?: Checkpoint) {
  assert(typeof pin === 'string' && /^[a-f0-9]{64}$/.test(pin), '需要预置的授权摘要')
  const state = replay(history, pin)
  if (previous) {
    assert(Number.isSafeInteger(previous.sequence) && previous.sequence > 0 &&
      state.digests[previous.sequence - 1] === previous.head, '授权历史回滚或分叉')
    assert(Number.isSafeInteger(previous.revision) && previous.revision >= 0 &&
      (previous.revision === 0 ? previous.directory === '' : /^[a-f0-9]{64}$/.test(previous.directory)), '本地版本记录损坏')
    if (previous.sequence === history.length) return { state, checkpoint: previous }
  }
  const checkpoint = { sequence: history.length, head: head(state), revision: 0, directory: '' }
  return { state, checkpoint }
}

export function accept(update: ReturnType<typeof advance>, file: string) {
  const { state, checkpoint } = update
  const grant = active(state)
  const id = keyId(grant.publicKey)
  const result = openDirectory(file, id, grant.publicKey, checkpoint.revision, grant)
  checkRoles(state, result.entries)
  const directory = digest(result.catalog.payload)
  assert(result.revision !== checkpoint.revision || directory === checkpoint.directory, '同版本目录内容冲突')
  return {
    checkpoint: { ...checkpoint, revision: result.revision, directory },
    entries: result.entries,
    expiresAt: result.expiresAt,
    publisherSource: {
      roots: new Map([[id, grant.publicKey]]),
      minimumRevision: result.revision,
      read: () => result.catalog,
    },
  }
}
