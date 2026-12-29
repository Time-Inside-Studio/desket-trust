import assert from 'node:assert/strict'
import { createPrivateKey, createPublicKey, randomUUID } from 'node:crypto'
import { linkSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { build, checkHistory, fingerprint, loadEntries, signDirectory, verifyDirectory } from './directory'

const root = dirname(import.meta.dir)

function main() {
  const [command, ...args] = process.argv.slice(2)
  const entries = loadEntries(root)
  if (command === 'check') {
    assert(args.length <= 1, 'bun run check [previous-checkout]')
    if (args.length) checkHistory(loadEntries(args[0]), entries)
    build(entries, Number.MAX_SAFE_INTEGER, Date.now() + 86_400_000)
    for (const key of entries.keys) {
      const state = entries.revoked.includes(key.keyId) ? 'revoked' : key.scopes.join(',')
      console.log(key.publisherId, key.keyId, state, fingerprint(key.publicKey))
    }
    console.log('已登记', entries.keys.length, '已撤销', entries.revoked.length)
    return
  }
  if (command === 'sign') {
    assert(args.length === 3, 'bun run sign <revision> <root-id> <private.pem>')
    const [version, keyId, path] = args
    const revision = Number(version)
    const secret = createPrivateKey(readFileSync(path))
    const catalog = signDirectory(entries, revision, keyId, secret)
    const pem = createPublicKey(secret).export({ type: 'spki', format: 'pem' }).toString()
    const file = JSON.stringify(catalog) + '\n'
    verifyDirectory(entries, file, keyId, pem, revision)
    const folder = join(root, 'dist', 'v1', String(revision))
    mkdirSync(folder, { recursive: true })
    const output = join(folder, 'registry.json')
    const temporary = join(folder, randomUUID() + '.tmp')
    writeFileSync(temporary, file, { flag: 'wx' })
    try {
      linkSync(temporary, output)
    } finally {
      unlinkSync(temporary)
    }
    console.log('根公钥 SHA-256', fingerprint(pem))
    console.log(output)
    return
  }
  assert(command === 'verify' && args.length === 4, 'bun run verify <registry.json> <root-id> <public.pem> <minimum-revision>')
  const [file, keyId, path, minimum] = args
  const result = verifyDirectory(entries, readFileSync(file, 'utf8'), keyId, readFileSync(path, 'utf8'), Number(minimum))
  console.log('验签通过，版本', result.revision, '有效期至', new Date(result.expiresAt).toISOString())
}

try {
  main()
} catch (error) {
  console.error(error instanceof Error ? error.message : '目录处理失败')
  process.exitCode = 1
}
