import { expect, test } from 'bun:test'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { digest, head, replay } from '../scripts/authority'
import { accept, advance } from '../scripts/release'
import { json } from '../scripts/files'

test('offline CLI ceremony with separate media, encrypted key recovery and durable checkpoints', () => {
  const base = mkdtempSync(join(tmpdir(), 'desket-ceremony-'))
  const cwd = join(base, 'checkout')
  function run(args: string[], success = true) {
    const result = Bun.spawnSync([process.execPath, 'run', 'trust', ...args], { cwd })
    expect(result.exitCode === 0, args[0] + ' ' + result.stderr.toString()).toBe(success)
    return result.stdout.toString()
  }
  function approve(path: string, draft: string, name: string, out: string) {
    const hash = digest(Buffer.from(json(join(cwd, draft)).payload, 'base64'))
    expect(run(['inspect', path, draft])).toContain(hash)
    run(['approve', path, draft, hash, '../private/' + name, '../unlock/' + name, out])
  }
  try {
    for (const dir of ['private', 'unlock', 'checkout', 'checkout/publishers']) mkdirSync(join(base, dir))
    for (const path of ['package.json', 'scripts']) cpSync(join(import.meta.dir, '..', path), join(cwd, path), { recursive: true })
    for (const path of ['revoked.json', 'empty.json']) writeFileSync(join(cwd, path), '[]\n')
    for (const name of ['a', 'b', 'c', 'd', 'issuer', 'author']) {
      run(['keygen', '../private/' + name, '../unlock/' + name, name + '.pem'])
      expect(readFileSync(join(base, 'private', name), 'utf8')).toStartWith('-----BEGIN ENCRYPTED PRIVATE KEY-----')
    }
    const key = { publisherId: 'example.author', keyId: 'example.key', publicKey: readFileSync(join(cwd, 'author.pem'), 'utf8') }
    writeFileSync(join(cwd, 'publishers', key.keyId + '.json'), JSON.stringify(key))
    run(['root', 'empty.json', 'a.pem', 'b.pem', 'c.pem', 'bootstrap'])
    approve('empty.json', 'bootstrap', 'a', 'first')
    run(['apply', 'empty.json', 'first', 'roots'], false)
    approve('empty.json', 'first', 'b', 'second')
    run(['apply', 'empty.json', 'second', 'roots'])
    const pin = head(replay(json(join(cwd, 'roots'))))
    run(['delegate', 'roots', 'issuer.pem', 'grant'])
    approve('roots', 'grant', 'b', 'third')
    approve('roots', 'third', 'c', 'fourth')
    run(['apply', 'roots', 'fourth', 'authority.json'])
    run(['check'])
    const history = json(join(cwd, 'authority.json'))
    const current = head(replay(history, pin))
    const sign = ['sign', 'authority.json', current, '1', '../private/issuer', '../unlock/issuer']
    run([...sign.slice(0, -1), '../unlock/a'], false)
    run(sign)
    run(sign, false)
    const registry = 'dist/v1/2/1/registry.json'
    const verify = ['verify', 'authority.json', pin, registry, 'checkpoint']
    run(verify)
    run(verify)
    expect(json(join(cwd, 'checkpoint')).revision).toBe(1)
    const verified = accept(advance(history, pin), readFileSync(join(cwd, registry), 'utf8'))
    expect(verified.entries.keys[0].publicKey).toBe(key.publicKey)
    expect(verified.publisherSource.read().payload).toBeInstanceOf(Buffer)
    run(['root', 'authority.json', 'b.pem', 'c.pem', 'd.pem', 'rotate'])
    approve('authority.json', 'rotate', 'b', 'fifth')
    approve('authority.json', 'fifth', 'c', 'sixth')
    run(['apply', 'authority.json', 'sixth', 'rotated'])
    run(['verify', 'rotated', pin, registry, 'checkpoint'], false)
    expect(json(join(cwd, 'checkpoint')).sequence).toBe(3)
    run(verify, false)
  } finally {
    rmSync(base, { recursive: true, force: true })
  }
}, 30_000)
