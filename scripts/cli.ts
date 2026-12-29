import assert from 'node:assert/strict'
import { existsSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { approve, checkRoles, head, inspect, keyId, propose, replay, type Proposal } from './authority'
import { build, checkHistory, fingerprint, loadEntries } from './directory'
import { generate, json, read, repo, serialize, unlock, withCheckpoint, writeNew } from './files'
import { accept, advance, issue } from './release'

function check(previous?: string) {
  const entries = loadEntries(repo)
  const history = json(join(repo, 'authority.json'))
  const state = replay(history)
  if (previous) {
    checkHistory(loadEntries(previous), entries)
    const previousPath = join(previous, 'authority.json')
    const prior = existsSync(previousPath) ? json(previousPath) : []
    assert.deepEqual(history.slice(0, prior.length), prior, '授权历史应按顺序追加')
  }
  checkRoles(state, entries)
  build(entries, Number.MAX_SAFE_INTEGER, Date.now() + 86_400_000, { authority: '0'.repeat(64), issuedAt: Date.now() })
  for (const key of entries.keys) {
    const status = entries.revoked.includes(key.keyId) ? 'revoked' : key.scopes.join(',')
    console.log(key.publisherId, key.keyId, status, fingerprint(key.publicKey))
  }
  console.log('已登记', entries.keys.length, '已撤销', entries.revoked.length, '授权历史', history.length, head(state))
}

function sign(args: string[]) {
  assert(args.length === 5, 'sign <history> <expected-head> <revision> <private.pem> <unlock.bin>')
  const [path, expected, version, privateFile, unlockFile] = args
  const update = advance(json(path), expected)
  assert(head(update.state) === expected, '请核对当前授权摘要')
  const revision = Number(version)
  const entries = loadEntries(repo)
  const file = serialize(issue(update.state, entries, revision, unlock(privateFile, unlockFile)))
  assert.deepEqual(accept(update, file).entries, entries, '签发自检失败')
  const folder = join(repo, 'dist', 'v1', String(update.checkpoint.sequence), String(revision))
  mkdirSync(folder, { recursive: true })
  const output = join(folder, 'registry.json')
  writeNew(output, file)
  console.log(output)
}

function verify(args: string[]) {
  assert(args.length === 4, 'verify <history> <pin> <registry.json> <checkpoint>')
  const [path, pin, registry, checkpoint] = args
  withCheckpoint(checkpoint, (previous, save) => {
    const update = advance(json(path), pin, previous)
    if (update.checkpoint !== previous) save(update.checkpoint)
    const result = accept(update, read(registry, 2 * 1024 * 1024).toString('utf8'))
    assert.deepEqual(result.entries, loadEntries(repo), '目录与当前审核记录不一致')
    save(result.checkpoint)
    console.log('验签通过，版本', result.checkpoint.revision, '有效期至', new Date(result.expiresAt).toISOString())
  })
}

function main() {
  const [command, ...args] = process.argv.slice(2)
  switch (command) {
    case 'check':
      assert(args.length <= 1, 'check [previous-checkout]')
      return check(args[0])
    case 'keygen':
      assert(args.length === 3, 'keygen <private.pem> <unlock.bin> <public.pem>')
      console.log('公钥 ID', keyId(generate(args[0], args[1], args[2])))
      return
    case 'sign': return sign(args)
    case 'verify': return verify(args)
  }
  assert(['root', 'delegate', 'inspect', 'approve', 'apply'].includes(command) && args.length,
    'bun run trust <keygen|root|delegate|inspect|approve|apply|sign|verify|check> ...')
  const [path, ...params] = args
  const history: Proposal[] = json(path)
  const state = replay(history)
  console.log('当前序号', history.length, '当前摘要', head(state), '根密钥', state.roots.map(keyId))
  if (state.grant) console.log('目录密钥', keyId(state.grant.publicKey), '有效期至', new Date(state.grant.expiresAt).toISOString())
  if (command === 'root' || command === 'delegate') {
    assert(params.length === (command === 'root' ? 4 : 2), 'root <history> <A.pem> <B.pem> <C.pem> <draft> 或 delegate <history> <public.pem> <draft>')
    const keys = params.slice(0, -1).map(file => read(file, 1024).toString('utf8'))
    writeNew(params.at(-1)!, serialize(propose(state, keys)))
    return
  }
  if (command === 'inspect' && !params.length) return
  assert(params.length, '请提供待签文件')
  const draft: Proposal = json(params[0])
  const review = inspect(state, draft)
  const change = review.data
  console.log('待签序号', change.sequence, '用途', change.role, '摘要', review.digest)
  if (change.role === 'root') console.log('新根密钥', change.keys.map(keyId))
  else console.log('新目录密钥', keyId(change.publicKey), '有效期至', new Date(change.expiresAt).toISOString())
  console.log('已有签名', [...review.signed])
  if (command === 'inspect') return
  if (command === 'approve') {
    assert(params.length === 5, 'approve <history> <draft> <expected-digest> <private.pem> <unlock.bin> <output>')
    const [, expected, privateFile, unlockFile, output] = params
    assert.equal(review.digest, expected, '请核对待签内容摘要')
    const signed = approve(state, draft, expected, unlock(privateFile, unlockFile))
    writeNew(output, serialize(signed))
    return
  }
  assert(params.length === 2, 'apply <history> <signed-draft> <new-history>')
  inspect(state, draft, true)
  writeNew(params[1], serialize([...history, draft]))
}

try {
  main()
} catch (error) {
  console.error(error instanceof Error ? error.message : '目录处理失败')
  process.exitCode = 1
}
