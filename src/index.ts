import {
  createGooglePlay, isGoogleProduct, isPlayToken, reconcileVoidedPurchases, settlePurchase,
  type BillingStore,
} from "./billing.ts"
import {
  allowOrigin, checkLimit, checkTimestamp, clientAddress, jwt, OperatorAuthError, requireOperator, sha256, verifyHmac,
} from "./security.ts"
import { Supabase, type AuthUser } from "./supabase.ts"
import { ApiError, type Env } from "./types.ts"
import {
  email, installationId, integer, isObject, jsonBody, MAX_SAVE_REQUEST_BYTES,
  object, parseJson, password, readBody, rewardEvent, savePayload, stringMatching,
} from "./validation.ts"

type Scope = "public" | "auth" | "player" | "internal"
type Route = { label: string; scope: Scope }
type Actor = { token: string; user: AuthUser }

const routes = new Map<string, Route>([
  ["GET /health", { label: "health", scope: "public" }],
  ["POST /v1/account/register", { label: "register", scope: "auth" }],
  ["POST /v1/account/login", { label: "login", scope: "auth" }],
  ["POST /v1/account/refresh", { label: "refresh", scope: "auth" }],
  ["POST /v1/account/password/forgot", { label: "forgot_password", scope: "auth" }],
  ["POST /v1/account/logout", { label: "logout", scope: "player" }],
  ["GET /v1/account/session", { label: "session", scope: "player" }],
  ["GET /v1/account/profile", { label: "profile", scope: "player" }],
  ["GET /v1/account/save", { label: "get_save", scope: "player" }],
  ["PUT /v1/account/save", { label: "put_save", scope: "player" }],
  ["GET /v1/account/recovery", { label: "recovery", scope: "player" }],
  ["POST /v1/skins/purchase", { label: "buy_skin", scope: "player" }],
  ["GET /v1/billing/wallet", { label: "wallet", scope: "player" }],
  ["POST /v1/billing/installation", { label: "link_installation", scope: "player" }],
  ["POST /v1/billing/verify", { label: "verify_purchase", scope: "player" }],
  ["POST /v1/internal/rewards/crystals", { label: "award_crystals", scope: "internal" }],
  ["GET /v1/internal/diagnostics/supabase", { label: "supabase_diagnostics", scope: "internal" }],
  ["POST /v1/internal/billing/refunds", { label: "refunds", scope: "internal" }],
])

const basicSkins = new Set(["red", "green", "yellow", "earth", "mint", "berry", "sunny"])
const progressSkins = new Set([
  "fire", "ice", "lightning", "ninja", "ghost", "robot", "pirate", "clown", "galaxy",
  "rainbow", "diamond", "gold", "neon", "king", "legendary",
])
const walletColumns = "earned_crystals,purchased_crystals,purchase_debt,billing_revision,billing_total"
const MAX_UINT = Number.MAX_SAFE_INTEGER

function json(data: unknown, status = 200): Response {
  return Response.json(data, { status })
}

function preflight(request: Request, path: string, origin: string | null): Response {
  const desired = request.headers.get("access-control-request-method") ?? ""
  const target = routes.get(desired + " " + path)
  const names = (request.headers.get("access-control-request-headers") ?? "")
    .split(",").map(header => header.trim().toLowerCase()).filter(Boolean)
  if (!origin || !target || target.scope === "internal" ||
      names.some(header => header !== "authorization" && header !== "content-type")) {
    throw new ApiError(403, "preflight_not_allowed")
  }
  return new Response(null, {
    status: 204,
    headers: {
      "Access-Control-Allow-Methods": desired,
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Max-Age": "600",
      Vary: "Access-Control-Request-Method, Access-Control-Request-Headers",
    },
  })
}

async function publicAuth(name: string, request: Request, db: Supabase): Promise<Response> {
  if (name === "refresh") {
    const body = await jsonBody(request, ["refresh_token"])
    const token = stringMatching(body.refresh_token, /^[A-Za-z0-9_-]{8,512}$/, "invalid_refresh_token")
    return json(await db.refresh(token))
  }
  if (name === "forgot_password") {
    const body = await jsonBody(request, ["email"])
    await db.recover(email(body.email))
    return json({ status: "accepted" }, 202)
  }
  const body = await jsonBody(request, ["email", "password"])
  const address = email(body.email)
  const passphrase = password(body.password, name === "register")
  if (name === "register") {
    await db.signup(address, passphrase)
    return json({ status: "verification_required" }, 202)
  }
  return json(await db.signIn(address, passphrase))
}

function expectDbNumber(value: unknown, max = MAX_UINT): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > max) {
    throw new ApiError(502, "invalid_database_response")
  }
  return value
}

async function profile(db: Supabase, actor: Actor) {
  const row = await db.readOne("profiles", "id,display_name,created_at,updated_at", { id: actor.user.id }, actor.token)
  if (!row) throw new ApiError(409, "profile_not_ready")
  if (row.id !== actor.user.id) throw new ApiError(502, "invalid_database_response")
  return row
}

async function readProgress(db: Supabase, actor: Actor) {
  const row = await db.readOne("player_progress", "version,save", { user_id: actor.user.id }, actor.token)
  if (!row) throw new ApiError(409, "profile_not_ready")
  const version = expectDbNumber(row.version)
  if (typeof row.save !== "string" || (version === 0) !== (row.save === "")) {
    throw new ApiError(502, "invalid_database_response")
  }
  return { version, save: row.save }
}

async function wallet(db: Supabase, actor: Actor) {
  const row = await db.readOne("player_wallets", walletColumns, { user_id: actor.user.id }, actor.token)
  if (!row) throw new ApiError(409, "profile_not_ready")
  const earned = expectDbNumber(row.earned_crystals, 1_000_000_000)
  const purchased = expectDbNumber(row.purchased_crystals, 1_000_000_000)
  return {
    earned_crystals: earned,
    purchased_crystals: purchased,
    purchase_debt: expectDbNumber(row.purchase_debt, 1_000_000_000),
    available_crystals: earned + purchased,
    revision: expectDbNumber(row.billing_revision),
    total: expectDbNumber(row.billing_total, 1_000_000_000),
  }
}

async function recovery(db: Supabase, actor: Actor): Promise<Response> {
  const byOwner = { user_id: actor.user.id }
  const [identity, savedProgress, balance, ownedSkins, records] = await Promise.all([
    profile(db, actor),
    readProgress(db, actor),
    wallet(db, actor),
    db.readRows("owned_skins", "skin_id,source,acquired_at", byOwner, actor.token),
    db.readOne("player_records", "best_score,progression_score", byOwner, actor.token),
  ])
  return json({ user: actor.user, profile: identity, progress: savedProgress, wallet: balance, owned_skins: ownedSkins, records })
}

async function storeProgress(request: Request, db: Supabase, actor: Actor): Promise<Response> {
  const body = await jsonBody(request, ["version", "save"], MAX_SAVE_REQUEST_BYTES)
  const { version, save } = savePayload(body)
  const result: unknown = await db.rpc("bl_save_progress", {
    p_user_id: actor.user.id, p_expected_version: version, p_save: save,
  })
  if (!isObject(result)) throw new ApiError(502, "invalid_database_response")
  const revision = expectDbNumber(result.version)
  if (result.error === "save_conflict") return json({ error: "save_conflict", version: revision }, 409)
  if (result.error !== undefined) throw new ApiError(502, "invalid_database_response")
  return json({ version: revision })
}

async function buySkin(request: Request, env: Env, db: Supabase, actor: Actor): Promise<Response> {
  const body = await jsonBody(request, ["skin_id", "eligibility"])
  const id = stringMatching(body.skin_id, /^[a-z_]{1,32}$/, "invalid_skin")
  if (progressSkins.has(id)) {
    const denied = "skin_requirements_unverified"
    if (!env.SKIN_ELIGIBILITY_SECRET || body.eligibility === undefined) throw new ApiError(403, denied)
    const proof = object(body.eligibility, ["timestamp", "signature"])
    const timestamp = checkTimestamp(proof.timestamp, denied)
    await verifyHmac(env.SKIN_ELIGIBILITY_SECRET, ["BL-SKIN-1", timestamp, actor.user.id, id].join("."),
      proof.signature, "skin_eligibility_unavailable", denied)
  } else if (!basicSkins.has(id)) {
    throw new ApiError(409, "skin_not_for_sale")
  }
  const state: unknown = await db.rpc("bl_buy_skin", { p_user_id: actor.user.id, p_skin_id: id })
  if (state === "purchased" || state === "already_owned") return json({ state })
  if (state === "insufficient_funds" || state === "not_for_sale") throw new ApiError(409, state)
  throw new ApiError(502, "invalid_database_response")
}

function billingStore(db: Supabase): BillingStore {
  return {
    receipt: tokenHash => db.readOne("purchase_receipts", "user_id,product_id,state", { token_sha256: tokenHash }),
    rpc: <T>(name: string, args: Record<string, unknown>) => db.rpc<T>(name, args),
  }
}

async function linkInstallation(request: Request, db: Supabase, actor: Actor): Promise<Response> {
  const input = await jsonBody(request, ["installation_id"])
  const installationHash = await sha256(installationId(input.installation_id))
  const linked: unknown = await db.rpc("bl_link_installation", {
    p_user_id: actor.user.id, p_installation_sha256: installationHash,
  })
  if (linked === false) throw new ApiError(409, "installation_already_linked")
  if (linked !== true) throw new ApiError(502, "invalid_database_response")
  return json({ status: "linked" })
}

async function verifyPurchase(request: Request, env: Env, db: Supabase, actor: Actor): Promise<Response> {
  const input = await jsonBody(request, ["installation_id", "product", "token"])
  if (!isGoogleProduct(input.product) || !isPlayToken(input.token)) throw new ApiError(400, "invalid_purchase")
  const installationHash = await sha256(installationId(input.installation_id))
  const play = createGooglePlay(env.GOOGLE_PLAY_SERVICE_ACCOUNT_JSON ?? "")
  const state = await settlePurchase(play, billingStore(db),
    { userId: actor.user.id, installationHash, product: input.product, token: input.token })
  if (state === "invalid") throw new ApiError(403, "invalid_purchase")
  if (state === "not_linked" || state === "conflict") throw new ApiError(409, state)
  const balance = await wallet(db, actor)
  return json({ state, revision: balance.revision, total: balance.total })
}

async function internalRoute(name: string, request: Request, env: Env, requestId: string): Promise<Response> {
  if (name === "award_crystals") {
    const denied = "invalid_reward_signature"
    const timestamp = checkTimestamp(request.headers.get("x-reward-timestamp"), denied)
    const body = await readBody(request, 4096)
    await verifyHmac(env.REWARD_SIGNING_SECRET, timestamp + "." + body,
      request.headers.get("x-reward-signature"), "reward_issuer_not_configured", denied)
    const event = rewardEvent(parseJson(body))
    const state: unknown = await new Supabase(env).rpc("bl_award_crystals", {
      p_user_id: event.userId, p_source: event.source, p_event_ref: event.reference, p_amount: event.amount,
    })
    if (state === "credited" || state === "already_credited") return json({ state })
    if (state === "conflict") throw new ApiError(409, "reward_conflict")
    throw new ApiError(502, "invalid_database_response")
  }
  await requireOperator(request, env.OPS_TOKEN)
  if (name === "supabase_diagnostics") {
    const probes = await Supabase.probeConnection(env)
    const auth = probes.auth.category === "ok" ? "ok" : "unavailable"
    const data_api = probes.data_api.category === "ok" ? "ok" : "unavailable"
    const available = auth === "ok" && data_api === "ok"
    const event = JSON.stringify({ event: "supabase_probes", requestId, ...probes })
    if (available) console.info(event)
    else console.warn(event)
    return json({ status: available ? "ok" : "degraded", auth, data_api }, available ? 200 : 503)
  }
  const input = await jsonBody(request, ["start_time_ms", "page_token"])
  const startTime = input.start_time_ms === undefined ? undefined : integer(input.start_time_ms)
  const cursor = input.page_token === undefined ? undefined
    : stringMatching(input.page_token, /^[A-Za-z0-9._~+/=-]{1,2048}$/, "invalid_refund_cursor")
  const play = createGooglePlay(env.GOOGLE_PLAY_SERVICE_ACCOUNT_JSON ?? "")
  return json(await reconcileVoidedPurchases(play, billingStore(new Supabase(env)), startTime, cursor))
}

async function playerRoute(name: string, request: Request, env: Env, db: Supabase, actor: Actor): Promise<Response> {
  switch (name) {
    case "logout":
      await db.signOut(actor.token)
      return new Response(null, { status: 204 })
    case "session": return json({ user: actor.user })
    case "profile": return json({ profile: await profile(db, actor) })
    case "get_save": return json(await readProgress(db, actor))
    case "put_save": return storeProgress(request, db, actor)
    case "recovery": return recovery(db, actor)
    case "buy_skin": return buySkin(request, env, db, actor)
    case "wallet": return json(await wallet(db, actor))
    case "link_installation": return linkInstallation(request, db, actor)
    case "verify_purchase": return verifyPurchase(request, env, db, actor)
    default: throw new ApiError(404, "not_found")
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const requestId = crypto.randomUUID()
    const started = Date.now()
    let origin: string | null = null
    let label = "unmatched"
    let response: Response
    let operatorFailure: OperatorAuthError["reason"] | undefined
    try {
      origin = allowOrigin(request, env.ALLOWED_ORIGINS)
      const url = new URL(request.url)
      if (url.protocol !== "https:" && !["127.0.0.1", "localhost", "[::1]"].includes(url.hostname)) {
        throw new ApiError(400, "https_required")
      }
      if (url.search) throw new ApiError(400, "unexpected_query")
      if (request.method === "OPTIONS") {
        label = "preflight"
        response = preflight(request, url.pathname, origin)
      } else {
        const route = routes.get(request.method + " " + url.pathname)
        if (!route) throw new ApiError(404, "not_found")
        label = route.label
        const address = clientAddress(request)
        if (route.scope === "public") {
          if (env.PUBLIC_RATE_LIMIT) await checkLimit(env.PUBLIC_RATE_LIMIT, "health:" + address)
          response = json({ status: "ok" })
        } else {
          await checkLimit(env.PUBLIC_RATE_LIMIT, address)
          if (route.scope === "auth") {
            await checkLimit(env.AUTH_RATE_LIMIT, address)
            response = await publicAuth(label, request, new Supabase(env))
          } else if (route.scope === "internal") {
            if (origin) throw new ApiError(403, "origin_not_allowed")
            response = await internalRoute(label, request, env, requestId)
          } else {
            const token = jwt(request)
            const db = new Supabase(env)
            const user = await db.getUser(token)
            await checkLimit(env.USER_RATE_LIMIT, user.id)
            response = await playerRoute(label, request, env, db, { user, token })
          }
        }
      }
    } catch (error) {
      const expected = error instanceof ApiError
      response = json({ error: expected ? error.code : "internal_error" }, expected ? error.status : 500)
      if (error instanceof OperatorAuthError) operatorFailure = error.reason
    }

    const headers = new Headers(response.headers)
    headers.set("Cache-Control", "no-store")
    headers.set("X-Content-Type-Options", "nosniff")
    headers.set("X-Request-Id", requestId)
    headers.append("Vary", "Origin")
    if (origin) {
      headers.set("Access-Control-Allow-Origin", origin)
      headers.set("Access-Control-Expose-Headers", "X-Request-Id")
    }
    if (response.status === 429) headers.set("Retry-After", "60")
    if (operatorFailure) {
      console.warn(JSON.stringify({
        event: "operator_auth_failed", requestId, route: label, status: response.status, reason: operatorFailure,
      }))
    } else if (response.status >= 500) {
      console.warn(JSON.stringify({ requestId, route: label, status: response.status, ms: Date.now() - started }))
    }
    return new Response(response.body, { status: response.status, headers })
  },
} satisfies ExportedHandler<Env>
