import { lookup } from 'node:dns/promises'
import { isIP } from 'node:net'

/**
 * Every request the remote probe makes goes through `originBoundFetch`.
 * It exists for two reasons, both reported in an external review of
 * 0.17.2 (December 2026):
 *
 * 1. Credentials stay on the origin the user typed. fetch() follows
 *    redirects by itself and strips only `Authorization` on a cross-origin
 *    hop; a custom header such as `x-api-key` travelled with the request to
 *    whatever host a 307 pointed at. Redirects are now followed by hand and
 *    the user's credentials are attached only when the next hop is on the
 *    scan's own origin. The same rule covers addresses the server's metadata
 *    names (registration_endpoint, token_endpoint, jwks_uri).
 *
 * 2. A service that scans on behalf of strangers can refuse internal
 *    addresses for every hop, not only for the URL that was typed: pass
 *    `urlGuard: publicAddressGuard()`.
 */

/** Returns a reason when the URL must not be requested, otherwise null. */
export type UrlGuard = (url: URL) => Promise<string | null> | string | null

export interface OriginBoundInit extends RequestInit {
  /**
   * Headers that carry the user's secret. Sent only to the scan's own
   * origin, on the first request and on every redirect hop.
   */
  credentials_?: Record<string, string>
  /** Return a 3xx as it is instead of following it. */
  noFollow?: boolean
}

export type OriginBoundFetch = (url: string, init?: OriginBoundInit) => Promise<Response>

const REDIRECT = new Set([301, 302, 303, 307, 308])
const MAX_HOPS = 5

/**
 * True when `target` is the origin the user typed. An upgrade from http to
 * https on the same host and default ports counts as the same origin, since
 * that is the one redirect almost every server sends.
 */
export function sameScanOrigin(base: URL, target: URL): boolean {
  if (base.origin === target.origin) return true
  return base.protocol === 'http:' && target.protocol === 'https:'
    && base.hostname === target.hostname && base.port === '' && target.port === ''
}

export function originBoundFetch(
  f: typeof fetch,
  scanUrl: string,
  opts: { urlGuard?: UrlGuard } = {},
): OriginBoundFetch {
  const base = new URL(scanUrl)
  return async (url, init = {}) => {
    const { credentials_, noFollow, ...rest } = init
    let current = new URL(url)
    let method = (rest.method ?? 'GET').toUpperCase()
    let body = rest.body
    // Plain lower-cased object, not a Headers instance: callers that pass
    // their own fetchImpl read init.headers as an object.
    const plain: Record<string, string> = {}
    new Headers(rest.headers).forEach((v, k) => { plain[k.toLowerCase()] = v })
    for (let hop = 0; ; hop++) {
      if (current.protocol !== 'http:' && current.protocol !== 'https:') {
        throw new Error(`refused: ${current.protocol} is not http(s)`)
      }
      if (opts.urlGuard) {
        const reason = await opts.urlGuard(current)
        if (reason) throw new Error(`refused: ${reason}`)
      }
      const headers: Record<string, string> = { ...plain }
      if (credentials_ && sameScanOrigin(base, current)) {
        for (const [k, v] of Object.entries(credentials_)) headers[k.toLowerCase()] = v
      }
      const res = await f(current.toString(), { ...rest, method, body, headers, redirect: 'manual' })
      if (noFollow || !REDIRECT.has(res.status)) return res
      const location = res.headers.get('location')
      if (!location || hop >= MAX_HOPS) return res
      let next: URL
      try { next = new URL(location, current) } catch { return res }
      // 303 always becomes GET; 301/302 turn a POST into GET, as browsers do.
      if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === 'POST')) {
        method = 'GET'
        body = undefined
        delete plain['content-type']
      }
      try { await res.body?.cancel() } catch { /* nothing to release */ }
      current = next
    }
  }
}

function isPrivateAddress(ip: string): boolean {
  if (ip.includes(':')) {
    const v6 = ip.toLowerCase()
    if (v6.startsWith('::ffff:')) {
      const tail = v6.slice(7)
      if (tail.includes('.')) return isPrivateAddress(tail)
      // ::ffff:7f00:1 — the hex form of an IPv4-mapped address.
      const [hi = '0', lo = '0'] = tail.split(':')
      const n = (parseInt(hi, 16) << 16) | parseInt(lo, 16)
      return isPrivateAddress([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'))
    }
    return v6 === '::1' || v6 === '::' || /^f[cd]/.test(v6) || /^fe[89ab]/.test(v6) || v6.startsWith('64:ff9b:')
  }
  const [a = 0, b = 0] = ip.split('.').map(Number)
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224
  )
}

/**
 * Guard for scans run on behalf of other people: https only, and no host
 * that resolves to a loopback, private, link-local or otherwise internal
 * address. The name is resolved here and again by the request itself, so a
 * DNS answer that changes between the two is not covered; a deployment that
 * needs that closed must also block internal ranges at the network layer.
 */
export function publicAddressGuard(
  resolve: (host: string) => Promise<Array<{ address: string }>> = (host) => lookup(host, { all: true }),
): UrlGuard {
  return async (url) => {
    if (url.protocol !== 'https:') return 'only https:// addresses are scanned'
    if (url.username || url.password) return 'addresses with embedded credentials are not scanned'
    const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase()
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal') || host.endsWith('.local')) {
      return `${host} is not a public address`
    }
    let addrs: Array<{ address: string }>
    try {
      addrs = isIP(host) ? [{ address: host }] : await resolve(host)
    } catch {
      return `could not resolve ${host}`
    }
    if (addrs.length === 0) return `could not resolve ${host}`
    if (addrs.some((a) => isPrivateAddress(a.address))) return `${host} is not a public address`
    return null
  }
}
