import assert from 'node:assert/strict'
import { createPrivateKey, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto'
import { closeSync, existsSync, fsyncSync, lstatSync, openSync, readFileSync, realpathSync,
  renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, relative } from 'node:path'
import type { Checkpoint } from './release'

export const repo = dirname(import.meta.dir)

export function read(path: string, max = 4 * 1024 * 1024) {
  const stat = lstatSync(path)
  assert(stat.isFile() && stat.size <= max, '输入应为大小符合限制的普通文件')
  return readFileSync(path)
}

export function json(path: string) {
  const text = new TextDecoder('utf-8', { fatal: true }).decode(read(path))
  let value
  try {
    value = JSON.parse(text)
  } catch {
    throw new Error('JSON 文件格式错误')
  }
  assert(text === serialize(value), '请使用工具生成的标准 JSON 文件')
  return value
}

export function serialize(value: unknown) {
  return JSON.stringify(value) + '\n'
}

// Exclusive creation also works on removable media without hard-link support.
export function writeNew(path: string, data: string | Buffer) {
  const fd = openSync(path, 'wx', 0o600)
  try {
    writeFileSync(fd, data)
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

function storage(path: string) {
  const parent = realpathSync(dirname(path))
  const local = relative(realpathSync(repo), parent)
  assert(isAbsolute(local) || /^\.\.(?:[\\/]|$)/.test(local), '私钥与解锁文件应保存在仓库外')
  return parent
}

export function generate(privateFile: string, unlockFile: string, publicFile: string) {
  assert(storage(privateFile) !== storage(unlockFile), '请分别选择私钥与解锁介质')
  for (const path of [privateFile, unlockFile, publicFile]) assert(!existsSync(path), '输出文件已存在')
  const pair = generateKeyPairSync('ed25519')
  const passphrase = Buffer.from(randomBytes(32).toString('base64'), 'ascii')
  try {
    const encrypted = pair.privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase })
    assert(encrypted.toString().startsWith('-----BEGIN ENCRYPTED PRIVATE KEY-----'), '需要加密 PKCS#8')
    writeNew(unlockFile, passphrase)
    writeNew(privateFile, encrypted)
    const pem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString()
    assert(pair.privateKey.equals(unlock(privateFile, unlockFile)), '密钥恢复核对失败')
    writeNew(publicFile, pem)
    return pem
  } finally {
    passphrase.fill(0)
  }
}

export function unlock(privateFile: string, unlockFile: string) {
  const key = read(privateFile, 8192)
  const passphrase = read(unlockFile, 44)
  try {
    assert(passphrase.length === 44 && key.toString().startsWith('-----BEGIN ENCRYPTED PRIVATE KEY-----'), '需要加密私钥和解锁文件')
    const secret = createPrivateKey({ key, passphrase })
    assert(secret.asymmetricKeyType === 'ed25519', '需要 Ed25519 密钥')
    return secret
  } finally {
    passphrase.fill(0)
  }
}

export function withCheckpoint(path: string, action: (previous: Checkpoint | undefined, save: (value: Checkpoint) => void) => void) {
  const lock = path + '.lock'
  writeNew(lock, '')
  try {
    const previous = existsSync(path) ? json(path) : undefined
    assert(previous === undefined || (previous && typeof previous === 'object'), '本地版本记录损坏')
    action(previous, value => {
      const temporary = path + '.' + randomUUID() + '.tmp'
      writeNew(temporary, serialize(value))
      renameSync(temporary, path)
    })
  } finally {
    unlinkSync(lock)
  }
}
