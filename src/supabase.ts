import { ApiError, type Env } from "./types.ts";

export type AuthUser = {
  id: string;
  email: string;
  email_verified: true;
};

export type Session = {
  access_token: string;
  refresh_token: string;
  token_type: "bearer";
  expires_in: number;
  user: AuthUser;
};

type Row = Record<string, unknown>;
type Filters = Record<string, string | number | boolean>;
type ConfigurationReason = "missing_url" | "invalid_url" | "missing_key" | "invalid_key";
type ProbeCategory = "ok" | "authentication" | "configuration" | "redirect" | "dns" | "tls"
  | "timeout" | "rate_limited" | "service_unavailable" | "http_error" | "transport";
type ProbeResult = { category: ProbeCategory; http_status: number | null; reason?: ConfigurationReason };

class SupabaseConfigurationError extends ApiError {
  readonly reason: ConfigurationReason;

  constructor(reason: ConfigurationReason) {
    super(503, "service_not_configured");
    this.reason = reason;
  }
}

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const JWT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const IDENTIFIER = /^[a-z][a-z0-9_]{0,63}$/;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const UPSTREAM_TIMEOUT_MS = 8_000;

const TABLES = new Set([
  "profiles", "player_wallets", "crystal_transactions", "owned_skins",
  "player_progress", "player_records", "purchase_receipts", "sync_history",
]);

const FUNCTIONS = new Set([
  "bl_set_display_name", "bl_bind_legacy_account", "bl_link_installation", "bl_award_crystals",
  "bl_credit_google_purchase", "bl_mark_google_consumed", "bl_refund_google_purchase",
  "bl_grant_skin", "bl_buy_skin", "bl_record_best", "bl_save_progress", "bl_import_legacy_progress",
]);

function asRow(value: unknown): Row | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Row
    : undefined;
}

function validJwt(value: unknown): value is string {
  return typeof value === "string" && value.length <= 8192 && JWT.test(value);
}

function projectOrigin(value: string | undefined): string {
  if (!value) throw new SupabaseConfigurationError("missing_url");
  try {
    const url = new URL(value);
    if (url.protocol === "https:" && /^[a-z0-9-]+\.supabase\.co$/.test(url.hostname)
        && !url.port && !url.username && !url.password && url.pathname === "/" && !url.search && !url.hash) {
      return url.origin;
    }
  } catch {
    throw new SupabaseConfigurationError("invalid_url");
  }
  throw new SupabaseConfigurationError("invalid_url");
}

function configurationFailure(error: SupabaseConfigurationError): ProbeResult {
  return { category: "configuration", http_status: null, reason: error.reason };
}

function probeHttpCategory(response: Response): ProbeCategory {
  const { status } = response;
  if (status === 200) return "ok";
  if (status === 401 || status === 403) return "authentication";
  if (status === 429) return "rate_limited";
  if (status === 525 || status === 526) return "tls";
  if (status === 530 && response.headers.get("cf-error-type") === "1016") return "dns";
  if (status >= 300 && status < 400) return "redirect";
  if ([404, 405, 406, 415].includes(status)) return "configuration";
  return status >= 500 ? "service_unavailable" : "http_error";
}

function probeTransportCategory(error: unknown, signal: AbortSignal): ProbeCategory {
  const outer = asRow(error);
  const cause = asRow(outer?.cause);
  const code = typeof cause?.code === "string" ? cause.code : outer?.code;
  const message = typeof cause?.message === "string" ? cause.message : outer?.message;
  if (signal.aborted || outer?.name === "TimeoutError" || cause?.name === "TimeoutError"
      || code === "ETIMEDOUT" || code === "UND_ERR_CONNECT_TIMEOUT") return "timeout";
  if (typeof code === "string") {
    if (/^(?:ENOTFOUND|EAI_AGAIN|EAI_FAIL|ENODATA)$/.test(code)) return "dns";
    if (/^(?:ERR_TLS_|ERR_SSL_|CERT_|DEPTH_ZERO_|UNABLE_TO_VERIFY_|UNABLE_TO_GET_|SELF_SIGNED_)/.test(code)) {
      return "tls";
    }
  }
  if (typeof message === "string") {
    if (/\b(?:DNS (?:lookup|resolution) failed|origin DNS error)\b/i.test(message)) return "dns";
    if (/\b(?:(?:SSL|TLS) handshake failed|certificate verif(?:ication|y) failed)\b/i.test(message)) return "tls";
  }
  return "transport";
}

function verifiedUser(value: unknown): AuthUser {
  const user = asRow(value);
  if (!user || typeof user.id !== "string" || !UUID.test(user.id)) {
    throw new ApiError(502, "invalid_auth_response");
  }
  if (user.is_anonymous === true || (typeof user.role === "string" && user.role !== "authenticated")
      || typeof user.email !== "string" || user.email.length > 254 || !user.email.includes("@")
      || typeof user.email_confirmed_at !== "string" || !Number.isFinite(Date.parse(user.email_confirmed_at))) {
    throw new ApiError(403, "email_verification_required");
  }
  return { id: user.id.toLowerCase(), email: user.email, email_verified: true };
}

function parseSession(value: unknown): Session {
  const data = asRow(value);
  if (!data || !validJwt(data.access_token) || typeof data.refresh_token !== "string"
      || !/^[A-Za-z0-9_-]{8,512}$/.test(data.refresh_token)
      || typeof data.expires_in !== "number" || !Number.isSafeInteger(data.expires_in) || data.expires_in <= 0
      || typeof data.token_type !== "string" || data.token_type.toLowerCase() !== "bearer") {
    throw new ApiError(502, "invalid_auth_response");
  }
  return {
    access_token: data.access_token,
    refresh_token: data.refresh_token,
    token_type: "bearer",
    expires_in: data.expires_in,
    user: verifiedUser(data.user),
  };
}

function authError(status: number, code: unknown): ApiError {
  if (status === 429) return new ApiError(429, "rate_limited");
  if (code === "signup_disabled" || code === "email_provider_disabled") return new ApiError(503, "auth_provider_disabled");
  if (code === "email_not_confirmed") return new ApiError(403, "email_verification_required");
  if (code === "weak_password" || code === "validation_failed" || code === "email_address_invalid"
      || code === "captcha_failed") {
    return new ApiError(400, "invalid_credentials_input");
  }
  if ([400, 401, 403, 422].includes(status)) return new ApiError(401, "invalid_credentials");
  return new ApiError(502, "auth_upstream_error");
}

function dataError(status: number, code: unknown): ApiError {
  if (status === 429) return new ApiError(429, "rate_limited");
  if (code === "22023" || code === "22P02" || code === "23514") {
    return new ApiError(400, "invalid_db_input");
  }
  if (code === "23505") return new ApiError(409, "data_conflict");
  if (code === "23503" || code === "P0002") return new ApiError(409, "profile_not_ready");
  if (code === "PGRST202" || code === "PGRST205" || code === "42P01") {
    return new ApiError(503, "database_not_configured");
  }
  return new ApiError(502, "database_upstream_error");
}

async function readJson(response: Response): Promise<unknown> {
  if (response.status === 204) return null;
  const size = response.headers.get("content-length");
  if (size !== null && Number(size) > MAX_RESPONSE_BYTES) {
    if (response.body) await response.body.cancel().catch(() => {});
    throw new ApiError(502, "upstream_response_too_large");
  }
  if (!response.body) return null;

  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
  let length = 0;
  let data = "";
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      length += chunk.value.byteLength;
      if (length > MAX_RESPONSE_BYTES) {
        await reader.cancel();
        throw new ApiError(502, "upstream_response_too_large");
      }
      data += decoder.decode(chunk.value, { stream: true });
    }
    data += decoder.decode();
    return data ? JSON.parse(data) as unknown : null;
  } catch (error) {
    await reader.cancel().catch(() => {});
    if (error instanceof ApiError) throw error;
    throw new ApiError(502, "invalid_upstream_response");
  } finally {
    reader.releaseLock();
  }
}

export class Supabase {
  private readonly origin: string;
  private readonly env: Env;
  private readonly fetcher: typeof fetch;

  constructor(env: Env, fetcher: typeof fetch = (input, init) => fetch(input, init)) {
    this.env = env;
    this.fetcher = fetcher;
    this.origin = projectOrigin(env.SUPABASE_URL);
  }

  async signup(email: string, password: string): Promise<Session | null> {
    const { response, payload } = await this.request("/auth/v1/signup", "POST", { email, password });
    const data = asRow(payload);
    if (!response.ok) {
      const code = data?.code ?? data?.error_code;
      if (["user_already_exists", "email_exists", "user_exists"].includes(String(code))) return null;
      throw authError(response.status, code);
    }
    if (data && typeof data.access_token === "string") return parseSession(data);
    const id = data?.id ?? asRow(data?.user)?.id;
    if (typeof id === "string" && UUID.test(id)) return null;
    throw new ApiError(502, "invalid_auth_response");
  }

  async signIn(email: string, password: string): Promise<Session> {
    return this.authToken("password", { email, password });
  }

  async refresh(refreshToken: string): Promise<Session> {
    return this.authToken("refresh_token", { refresh_token: refreshToken });
  }

  async getUser(token: string): Promise<AuthUser> {
    if (!validJwt(token)) throw new ApiError(401, "invalid_token");
    const { response, payload } = await this.request("/auth/v1/user", "GET", undefined, token);
    if (!response.ok) {
      if ([400, 401, 403, 404].includes(response.status)) throw new ApiError(401, "invalid_token");
      throw authError(response.status, asRow(payload)?.code);
    }
    return verifiedUser(payload);
  }

  async signOut(token: string): Promise<void> {
    if (!validJwt(token)) throw new ApiError(401, "invalid_token");
    const { response, payload } = await this.request("/auth/v1/logout?scope=local", "POST", undefined, token);
    if (!response.ok) throw authError(response.status, asRow(payload)?.code);
  }

  async recover(email: string): Promise<void> {
    const { response, payload } = await this.request("/auth/v1/recover", "POST", { email });
    const code = asRow(payload)?.code;
    if (!response.ok && code !== "user_not_found") throw authError(response.status, code);
  }

  static async probeConnection(env: Env): Promise<{ auth: ProbeResult; data_api: ProbeResult }> {
    let client: Supabase;
    try {
      client = new Supabase(env);
    } catch (error) {
      if (!(error instanceof SupabaseConfigurationError)) throw error;
      const failure = configurationFailure(error);
      return { auth: failure, data_api: failure };
    }
    const [auth, data_api] = await Promise.all([
      client.probe("/auth/v1/health", false, "application/json"),
      client.probe("/rest/v1/", true, "application/openapi+json"),
    ]);
    return { auth, data_api };
  }

  async readOne<T = Row>(table: string, columns: string, filters: Filters, token?: string): Promise<T | null> {
    const rows = await this.readRows<T>(table, columns, filters, token, 2);
    if (rows.length > 1) throw new ApiError(502, "invalid_database_response");
    return rows[0] ?? null;
  }

  async readRows<T = Row>(table: string, columns: string, filters: Filters, token?: string,
      limit = 100): Promise<T[]> {
    const selected = columns.split(",").map(column => column.trim());
    if (!TABLES.has(table) || selected.some(column => !IDENTIFIER.test(column))
        || !Number.isInteger(limit) || limit < 1 || limit > 100) {
      throw new ApiError(500, "invalid_table_query");
    }
    const filterPairs = Object.entries(filters);
    if (!filterPairs.length || filterPairs.some(([name, value]) => !IDENTIFIER.test(name)
        || !["string", "number", "boolean"].includes(typeof value))) {
      throw new ApiError(500, "invalid_table_query");
    }
    const parameters = new URLSearchParams({ select: selected.join(","), limit: String(limit) });
    for (const [column, value] of filterPairs) parameters.set(column, "eq." + String(value));

    const { response, payload } = await this.request(
      "/rest/v1/" + table + "?" + parameters, "GET", undefined, token, token === undefined,
    );
    if (!response.ok) throw dataError(response.status, asRow(payload)?.code);
    if (!Array.isArray(payload) || payload.length > limit) throw new ApiError(502, "invalid_database_response");
    return payload.map(value => {
      const row = asRow(value);
      if (!row || selected.some(column => !Object.hasOwn(row, column))) {
        throw new ApiError(502, "invalid_database_response");
      }
      return Object.fromEntries(selected.map(column => [column, row[column]])) as T;
    });
  }

  async rpc<T = unknown>(name: string, args: Row): Promise<T> {
    if (!FUNCTIONS.has(name)) throw new ApiError(500, "invalid_database_function");
    const { response, payload } = await this.request("/rest/v1/rpc/" + name, "POST", args, undefined, true);
    if (!response.ok) throw dataError(response.status, asRow(payload)?.code);
    return payload as T;
  }

  private async authToken(grant: string, fields: Row): Promise<Session> {
    const { response, payload } = await this.request("/auth/v1/token?grant_type=" + grant, "POST", fields);
    if (!response.ok) {
      const data = asRow(payload);
      throw authError(response.status, data?.code ?? data?.error_code);
    }
    return parseSession(payload);
  }

  private async request(path: string, method: "GET" | "POST", body?: unknown, token?: string, privileged = false):
      Promise<{ response: Response; payload: unknown }> {
    const response = await this.fetchResponse(path, method, body, token, privileged);
    const payload = response.ok ? await readJson(response) : await readJson(response).catch(() => null);
    return { response, payload };
  }

  private async probe(path: string, privileged: boolean, accept: string): Promise<ProbeResult> {
    const signal = AbortSignal.timeout(UPSTREAM_TIMEOUT_MS);
    try {
      const headers = this.requestHeaders(undefined, undefined, privileged, accept);
      const response = await this.fetcher(this.origin + path, { method: "GET", headers, redirect: "manual", signal });
      if (response.body) void response.body.cancel().catch(() => {});
      return { category: probeHttpCategory(response), http_status: response.status || null };
    } catch (error) {
      if (error instanceof SupabaseConfigurationError) return configurationFailure(error);
      return { category: probeTransportCategory(error, signal), http_status: null };
    }
  }

  private requestHeaders(body: unknown, token: string | undefined, privileged: boolean, accept: string): Headers {
    const key = privileged ? this.env.SUPABASE_SECRET_KEY : this.env.SUPABASE_PUBLISHABLE_KEY;
    const pattern = privileged ? /^sb_secret_[A-Za-z0-9_-]+$/ : /^sb_publishable_[A-Za-z0-9_-]+$/;
    if (!key) throw new SupabaseConfigurationError("missing_key");
    if (!pattern.test(key)) throw new SupabaseConfigurationError("invalid_key");
    const headers = new Headers({
      apikey: key,
      Accept: accept,
      "Cache-Control": "no-store",
    });
    if (token !== undefined) {
      if (!validJwt(token)) throw new ApiError(401, "invalid_token");
      headers.set("Authorization", "Bearer " + token);
    }
    if (body !== undefined) headers.set("Content-Type", "application/json");
    return headers;
  }

  private async fetchResponse(path: string, method: "GET" | "POST", body?: unknown, token?: string,
      privileged = false): Promise<Response> {
    const headers = this.requestHeaders(body, token, privileged, "application/json");
    try {
      return await this.fetcher(this.origin + path, {
        method, headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        redirect: "error",
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      });
    } catch {
      throw new ApiError(502, "upstream_unavailable");
    }
  }
}
