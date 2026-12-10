import { storageKey } from './storage'

// A browser capability, scoped to one backend. It never represents a user login.
const memory = new Map<string, string>()
const valid = (token: unknown): token is string =>
  typeof token === 'string' && /^[a-f0-9]{64}$/.test(token)

// crypto.subtle 仅在安全上下文可用；不可用时整个访客身份降级为按 IP 键控，
// 否则验证码 iframe 无法拿到哈希，verify 与后续请求的键会不一致。
const available = () => !!window.crypto?.getRandomValues && !!window.crypto?.subtle

export function getGuestToken(server: string, create = false): string | undefined {
  if (!available()) return undefined
  const key = storageKey('ArtalkGuest', server)
  // Keep the credential stable for this document, including when a trusted
  // sidebar handoff cannot replace an older value in read-only storage.
  if (memory.has(key)) return memory.get(key)
  try {
    const stored = window.localStorage.getItem(key)
    if (valid(stored)) {
      memory.set(key, stored)
      return stored
    }
  } catch {
    // Storage may be blocked in an iframe. Keep the current page usable.
  }
  if (!create || !window.crypto?.getRandomValues) return undefined
  const bytes = window.crypto.getRandomValues(new Uint8Array(32))
  const token = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
  setGuestToken(server, token)
  return token
}

export function setGuestToken(server: string, token: string) {
  if (!valid(token)) return
  const key = storageKey('ArtalkGuest', server)
  memory.set(key, token)
  try {
    window.localStorage.setItem(key, token)
  } catch {
    // No persistence is possible, but the credential works for this page session.
  }
}

// 与服务端 GuestTokenHash 一致：hex 解码为 32 字节后做 SHA-256。
// 哈希可安全暴露给 iframe，密钥本身不可。
export async function getGuestTokenHash(server: string): Promise<string | undefined> {
  const token = getGuestToken(server)
  if (!token || !window.crypto?.subtle) return undefined
  const bytes = new Uint8Array(token.length / 2)
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(token.slice(i * 2, i * 2 + 2), 16)
  const digest = await window.crypto.subtle.digest('SHA-256', bytes)
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('')
}
