import type { RemoteProbe } from '../types'

/**
 * What the scan actually observed about calling tools without credentials.
 *
 * tools/list answering anonymously says nothing about tools/call: many
 * servers publish the catalog for discovery and ask for a token only when
 * a tool is invoked. Checks must not write "anonymous tool calls succeed"
 * unless a call was made and came back with a result.
 *
 * - `succeeded`    a tool was called without credentials and returned a
 *                  result that is not an error
 * - `refused`      every attempted call was turned away for missing
 *                  authentication (HTTP 401/403 or an auth-shaped tool error)
 * - `inconclusive` calls were attempted but failed for another reason
 *                  (region gate, rate limit, missing input), so they do not
 *                  show whether authentication is enforced
 * - `not-tested`   no tool was called (the default: --probe-tool-calls is
 *                  opt-in)
 */
export type AnonymousCallEvidence = 'succeeded' | 'refused' | 'inconclusive' | 'not-tested'

const AUTH_ERROR_RE = /\b(unauthori[sz]ed|unauthenticated|not authenticated|authentication (?:is )?required|auth(?:orization)? required|missing (?:bearer |access |api )?(?:token|key|credentials)|invalid (?:bearer |access )?token|sign[- ]?in required|login required|please (?:sign|log) in|forbidden|access denied)\b/i

/** True when a server's error text says the caller is not authenticated. */
export function isAuthErrorText(text: string): boolean {
  return AUTH_ERROR_RE.test(text)
}

/** A call refused for missing authentication, at the HTTP or JSON-RPC layer. */
function refusedForAuth(reason: string): boolean {
  if (/^HTTP 40[13]\b/.test(reason)) return true
  const rpc = /^JSON-RPC error(?: (-?\d+))?: (.*)$/s.exec(reason)
  if (!rpc) return false
  return rpc[1] === '401' || rpc[1] === '403' || AUTH_ERROR_RE.test(rpc[2] ?? '')
}

/**
 * Names what the call probe covered. Only a few tools are ever called
 * (read-only annotated, no required input), so a refusal on those is not
 * a statement about the rest. Findings must say which tools were tested.
 */
export function calledToolsNote(r: Pick<RemoteProbe, 'tools'>): { called: string[]; notCalled: number; text: string } {
  const called = r.tools.filter((t) => t.callProbe?.attempted).map((t) => t.name)
  const notCalled = r.tools.length - called.length
  const text = called.length === 0
    ? 'No tool was called.'
    : `Called without credentials: ${called.join(', ')}.` + (notCalled > 0
      ? ` The other ${notCalled} tool(s) were not called, so this scan does not show whether they ask for credentials.`
      : ' That is every tool the server lists.')
  return { called, notCalled, text }
}

export function anonymousCallEvidence(r: Pick<RemoteProbe, 'tools' | 'userAuthHeaderUsed'>): AnonymousCallEvidence {
  // A probe made with the user's own credentials is not anonymous.
  if (r.userAuthHeaderUsed) return 'not-tested'
  const attempted = r.tools.filter((t) => t.callProbe?.attempted)
  if (attempted.length === 0) return 'not-tested'
  let refused = 0
  for (const t of attempted) {
    const p = t.callProbe!
    if (p.outcome === 'ok') return 'succeeded'
    if (p.outcome === 'error' && refusedForAuth(p.reason ?? '')) { refused++; continue }
    if (p.outcome === 'tool-error') {
      const text = (p.content ?? []).map((c) => c.text ?? '').join(' ')
      if (AUTH_ERROR_RE.test(text)) refused++
    }
  }
  return refused === attempted.length ? 'refused' : 'inconclusive'
}

/** True when the server publishes OAuth metadata that names an authorization server. */
export function advertisesOAuth(r: Pick<RemoteProbe, 'oauthAuthServer' | 'oauthProtectedResource'>): boolean {
  if (r.oauthAuthServer) return true
  const servers = (r.oauthProtectedResource as { authorization_servers?: unknown } | undefined)?.authorization_servers
  return Array.isArray(servers) && servers.length > 0
}

/**
 * Sentence for findings on a server that advertises OAuth while tools/list
 * answers without credentials. Says only what was observed.
 */
export function optionalOAuthNote(r: Pick<RemoteProbe, 'tools' | 'userAuthHeaderUsed'>): string {
  switch (anonymousCallEvidence(r)) {
    case 'succeeded':
      return 'OAuth is advertised but not enforced: a tool call without credentials returned a result.'
    case 'refused':
      return 'OAuth is advertised and tools/list answers without credentials, but tool calls without credentials were refused.'
    case 'inconclusive':
      return 'OAuth is advertised and tools/list answers without credentials. Tool calls without credentials failed for a reason unrelated to authentication, so enforcement on tools/call is not established.'
    default:
      return 'OAuth is advertised and tools/list answers without credentials. No tool was called, so enforcement on tools/call was not tested.'
  }
}
