import { ApiError, type RateLimit } from "./types.ts"

const encoder = new TextEncoder()
const signaturePattern = /^[a-f0-9]{64}$/
const secretPattern = /^[A-Za-z0-9_-]{43,86}$/

type OperatorFailure = "binding_missing" | "binding_invalid"
  | "authorization_missing" | "authorization_malformed" | "token_mismatch"

export class OperatorAuthError extends ApiError {
  readonly reason: OperatorFailure

  constructor(reason: OperatorFailure) {
    const configurationError = reason === "binding_missing" || reason === "binding_invalid"
    super(configurationError ? 503 : 403, configurationError ? "operations_unavailable" : "not_authorized")
    this.reason = reason
  }
}

export function jwt(request: Request): string {
  const authorization = request.headers.get("authorization") ?? ""
  const token = authorization.length <= 8199
    ? /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i.exec(authorization)?.[1]
    : undefined
  if (!token) throw new ApiError(401, "invalid_session")
  return token
}

export async function checkLimit(limiter: RateLimit | undefined, key: string): Promise<void> {
  if (!limiter) throw new ApiError(503, "service_not_configured")
  if (!(await limiter.limit({ key })).success) throw new ApiError(429, "rate_limited")
}

export function clientAddress(request: Request): string {
  const ip = request.headers.get("cf-connecting-ip")
  return ip && /^[a-fA-F0-9:.]{3,45}$/.test(ip) ? ip : "unknown"
}

export function allowOrigin(request: Request, configuration: string | undefined): string | null {
  const origin = request.headers.get("origin")
  if (origin === null) return null
  if (!/^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?$/.test(origin) || origin.length > 300
      || !configuration?.split(",").some(candidate => candidate.trim() === origin)) {
    throw new ApiError(403, "origin_not_allowed")
  }
  return origin
}

export async function sha256(value: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)))
  return Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("")
}

export function checkTimestamp(value: unknown, code: string): string {
  if (typeof value !== "string" || !/^[1-9][0-9]{9,11}$/.test(value)) {
    throw new ApiError(403, code)
  }
  const difference = Math.floor(Date.now() / 1000) - Number(value)
  if (difference < -30 || difference > 300) throw new ApiError(403, code)
  return value
}

function hmacSecret(value: string | undefined): Uint8Array<ArrayBuffer> | null {
  if (!value || !secretPattern.test(value)) return null
  try {
    const bytes = Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), char => char.charCodeAt(0))
    return bytes.byteLength >= 32 && bytes.byteLength <= 64 ? bytes : null
  } catch {
    return null
  }
}

export async function verifyHmac(secret: string | undefined, message: string,
    signature: unknown, disabledCode: string, deniedCode: string): Promise<void> {
  const raw = hmacSecret(secret)
  if (!raw) throw new ApiError(503, disabledCode)
  if (typeof signature !== "string" || !signaturePattern.test(signature)) {
    throw new ApiError(403, deniedCode)
  }
  const bytes = new Uint8Array(32)
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = parseInt(signature.slice(index * 2, index * 2 + 2), 16)
  }
  const key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["verify"])
  if (!(await crypto.subtle.verify("HMAC", key, bytes, encoder.encode(message)))) {
    throw new ApiError(403, deniedCode)
  }
}

export async function requireOperator(request: Request, token: string | undefined): Promise<void> {
  if (!token) throw new OperatorAuthError("binding_missing")
  if (!secretPattern.test(token)) throw new OperatorAuthError("binding_invalid")
  const authorization = request.headers.get("authorization")
  if (!authorization) throw new OperatorAuthError("authorization_missing")
  const provided = /^Bearer +([A-Za-z0-9_-]{43,86})$/i.exec(authorization)?.[1]
  if (!provided) throw new OperatorAuthError("authorization_malformed")
  const [expected, actual] = await Promise.all([sha256(token), sha256(provided)])
  let differences = 0
  for (let index = 0; index < expected.length; index += 1) {
    differences |= expected.charCodeAt(index) ^ actual.charCodeAt(index)
  }
  if (differences !== 0) throw new OperatorAuthError("token_mismatch")
}
