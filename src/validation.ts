import { ApiError } from "./types.ts"

export const MAX_SAVE_BYTES = 256 * 1024
export const MAX_SAVE_REQUEST_BYTES = MAX_SAVE_BYTES * 6 + 256
export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const INSTALLATION = /^[0-9a-f]{32}$/
const TOKEN_DIGEST = /^[0-9a-f]{64}$/
const SAFE_ID = /^[A-Za-z0-9_.:-]{1,160}$/
const encoder = new TextEncoder()
const sections = new Map(Object.entries({
  profile: "version",
  progress: "best_score score_without_bonus skin unlocked",
  difficulty: "attempts",
  wallet: "crystals settled_round pending_round pending_crystals",
  settings: "sound music_enabled sfx_enabled music_volume sfx_volume vibration quality language show_all_languages",
  campaign: "stars reward_claims",
  rewards: "achievements claimed daily_day",
  boosters: "inventory selected used claims",
  collection: "favorites crystals_collected supreme_selection",
  ad_rewards: "skin_count coins_next_at coins_last_at transactions",
  challenges: "stats claims aura flawless_stages speed_clears",
  bosses: "results flawless swift",
  billing: "revision total debt local_receipts",
}).map(([section, keys]) => [section, new Set(keys.split(" "))]))
const prohibited = new Set(["__proto__", "constructor", "prototype"])
const rewardSources = new Set(["run", "stage", "boss", "challenge", "achievement", "daily", "milestone", "admob"])

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

export function object(value: unknown, allowed: readonly string[]): Record<string, unknown> {
  if (!isObject(value) || Object.keys(value).some(key => !allowed.includes(key))) {
    throw new ApiError(400, "invalid_request")
  }
  return value
}

export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    throw new ApiError(400, "invalid_json")
  }
}

export async function readBody(request: Request, maxBytes: number): Promise<string> {
  if (!/^application\/json(?:\s*;|$)/i.test(request.headers.get("content-type") ?? "")) {
    throw new ApiError(415, "json_required")
  }
  const length = request.headers.get("content-length")
  if (length !== null) {
    if (!/^\d+$/.test(length)) throw new ApiError(400, "invalid_request")
    if (Number(length) > maxBytes) throw new ApiError(413, "body_too_large")
  }
  if (!request.body) throw new ApiError(400, "invalid_request")
  const reader = request.body.getReader()
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })
  const fragments: string[] = []
  let bytes = 0
  try {
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      bytes += value.byteLength
      if (bytes > maxBytes) throw new ApiError(413, "body_too_large")
      fragments.push(decoder.decode(value, { stream: true }))
    }
    fragments.push(decoder.decode())
    return fragments.join("")
  } catch (error) {
    void reader.cancel().catch(() => {})
    if (error instanceof ApiError) throw error
    throw new ApiError(400, "invalid_request")
  } finally {
    reader.releaseLock()
  }
}

export async function jsonBody(request: Request, fields: readonly string[], limit = 4096) {
  return object(parseJson(await readBody(request, limit)), fields)
}

export function email(value: unknown): string {
  if (typeof value !== "string") throw new ApiError(400, "invalid_email")
  const normalized = value.trim().toLowerCase()
  if (normalized.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized) || /[\x00-\x1f\x7f]/.test(normalized)) {
    throw new ApiError(400, "invalid_email")
  }
  return normalized
}

export function password(value: unknown, registering = false): string {
  if (typeof value !== "string" || value.length < (registering ? 12 : 1) || encoder.encode(value).byteLength > 72) {
    throw new ApiError(400, "invalid_password")
  }
  return value
}

export function stringMatching(value: unknown, pattern: RegExp, code = "invalid_request"): string {
  if (typeof value !== "string" || !pattern.test(value)) throw new ApiError(400, code)
  return value
}

export function installationId(value: unknown): string {
  return stringMatching(value, INSTALLATION, "invalid_installation")
}

export function integer(value: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) {
    throw new ApiError(400, "invalid_number")
  }
  return value
}

export function rewardEvent(value: unknown) {
  const data = object(value, ["user_id", "source", "event_ref", "amount"])
  const userId = stringMatching(data.user_id, UUID, "invalid_reward")
  const reference = stringMatching(data.event_ref, SAFE_ID, "invalid_reward")
  const amount = integer(data.amount, 1, 1_000_000_000)
  const source = data.source
  if (typeof source !== "string" || !rewardSources.has(source) || (source === "admob" && amount !== 10)) {
    throw new ApiError(400, "invalid_reward")
  }
  return { userId, source, reference, amount }
}

export function savePayload(input: unknown): { version: number; save: string } {
  const envelope = object(input, ["version", "save"])
  const version = integer(envelope.version)
  const save = envelope.save
  if (typeof save !== "string" || !save || encoder.encode(save).byteLength > MAX_SAVE_BYTES) {
    throw new ApiError(400, "invalid_save")
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(save)
  } catch {
    throw new ApiError(400, "invalid_save")
  }
  if (!isObject(parsed) || !isObject(parsed.profile) ||
      !Number.isSafeInteger(parsed.profile.version) || Number(parsed.profile.version) < 1) {
    throw new ApiError(400, "invalid_save")
  }

  const queue: { value: unknown; depth: number }[] = []
  for (const [section, value] of Object.entries(parsed)) {
    const allowed = sections.get(section)
    if (!allowed || !isObject(value) || Object.keys(value).some(key => !allowed.has(key))) {
      throw new ApiError(400, "invalid_save")
    }
    queue.push({ value, depth: 0 })
  }
  let remaining = 12_000
  while (queue.length > 0) {
    const { value, depth } = queue.pop()!
    if (--remaining < 0 || depth > 9) throw new ApiError(400, "invalid_save")
    if (typeof value === "string" && (value.length > 1024 || value.includes("\0"))) {
      throw new ApiError(400, "invalid_save")
    }
    if (typeof value === "number" && (!Number.isFinite(value) || Math.abs(value) > Number.MAX_SAFE_INTEGER)) {
      throw new ApiError(400, "invalid_save")
    }
    if (Array.isArray(value)) {
      if (value.length > 10_000) throw new ApiError(400, "invalid_save")
      for (const entry of value) queue.push({ value: entry, depth: depth + 1 })
    } else if (isObject(value)) {
      for (const [key, entry] of Object.entries(value)) {
        if (key.length > 128 || key.includes("\0") || prohibited.has(key)) throw new ApiError(400, "invalid_save")
        queue.push({ value: entry, depth: depth + 1 })
      }
    }
  }
  if (isObject(parsed.billing) && parsed.billing.local_receipts !== undefined) {
    const receipts = parsed.billing.local_receipts
    if (!isObject(receipts) || Object.entries(receipts).some(([digest, sku]) =>
      !TOKEN_DIGEST.test(digest) || typeof sku !== "string" || !/^coins_(500|1500|3500|7500)$/.test(sku))) {
      throw new ApiError(400, "invalid_save")
    }
  }
  return { version, save }
}
