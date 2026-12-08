import { ApiError } from "./types.ts";

export const products = Object.freeze({
  coins_500: 500,
  coins_1500: 1500,
  coins_3500: 3500,
  coins_7500: 7500,
});

export type GoogleProduct = keyof typeof products;
export type ReceiptState = "verified" | "consumed" | "refunded";
export type PurchaseState =
  | "confirmed" | "pending" | "canceled" | "refunded" | "processing" | "invalid" | "not_linked" | "conflict";

interface GoogleOrder {
  readonly obfuscatedExternalAccountId: string;
  readonly purchaseState: 0 | 1 | 2;
  readonly consumptionState?: 0 | 1;
  readonly refundableQuantity?: 0 | 1;
}

interface VoidedPage {
  readonly tokens: string[];
  readonly nextPageToken: string | null;
}

export interface GooglePlay {
  inspect(product: GoogleProduct, token: string): Promise<GoogleOrder | null>;
  consume(product: GoogleProduct, token: string): Promise<void>;
  voided(startTime?: number, pageToken?: string): Promise<VoidedPage>;
}

export interface BillingStore {
  receipt(tokenHash: string): Promise<{
    user_id: string | null;
    product_id: string | null;
    state: ReceiptState;
  } | null>;
  rpc<T>(name: string, args: Record<string, unknown>): Promise<T>;
}

interface PurchaseInput {
  userId: string;
  installationHash: string;
  product: GoogleProduct;
  token: string;
}

const oauthUrl = "https://oauth2.googleapis.com/token";
const publisherUrl =
  "https://androidpublisher.googleapis.com/androidpublisher/v3/applications/com.bolinhalouca.game";
const androidPublisherScope = "https://www.googleapis.com/auth/androidpublisher";
const playTokenPattern = /^[A-Za-z0-9._~-]{16,1024}$(?![\s\S])/;
const digestPattern = /^[a-f0-9]{64}$(?![\s\S])/;
const pageSize = 20;
const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
const encoder = new TextEncoder();

function unavailable(): ApiError {
  return new ApiError(503, "google_play_unavailable");
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw unavailable();
  return value as Record<string, unknown>;
}

function urlBase64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function encodeClaims(value: Record<string, string | number>): string {
  return urlBase64(encoder.encode(JSON.stringify(value)));
}

async function tokenSha256(value: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function isGoogleProduct(value: unknown): value is GoogleProduct {
  return typeof value === "string" && Object.hasOwn(products, value);
}

export function isPlayToken(value: unknown): value is string {
  return typeof value === "string" && playTokenPattern.test(value);
}

function credentialsFromJson(json: string): { email: string; key: ArrayBuffer; kid?: string } {
  try {
    const data = object(JSON.parse(json));
    if (
      typeof data.client_email !== "string"
      || !/^[a-z0-9._-]{1,128}@[a-z0-9.-]{1,128}\.gserviceaccount\.com$(?![\s\S])/i.test(data.client_email)
      || typeof data.private_key !== "string"
      || data.private_key.length > 8192
      || (data.private_key_id !== undefined
        && (typeof data.private_key_id !== "string" || !/^[a-zA-Z0-9_-]{1,100}$/.test(data.private_key_id)))
    ) throw new Error("credentials");

    const pem = /^-----BEGIN PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END PRIVATE KEY-----$/.exec(
      data.private_key.trim(),
    );
    if (!pem?.[1]) throw new Error("pem");
    const key = Uint8Array.from(atob(pem[1].replace(/\s/g, "")), (character) => character.charCodeAt(0)).buffer;
    return { email: data.client_email, key, ...(data.private_key_id && { kid: data.private_key_id }) };
  } catch {
    throw new ApiError(503, "google_play_not_configured");
  }
}

export function createGooglePlay(
  credentialsJson: string,
  fetcher: typeof fetch = (input, init) => fetch(input, init),
): GooglePlay {
  const credentials = credentialsFromJson(credentialsJson);
  let importedKey: Promise<CryptoKey> | undefined;
  let cached: { accessToken: string; expiresAt: number } | undefined;
  let exchange: Promise<string> | undefined;

  async function askGoogle(url: string, init: RequestInit): Promise<Response> {
    try {
      return await fetcher(url, { ...init, redirect: "error", signal: AbortSignal.timeout(8000) });
    } catch {
      throw unavailable();
    }
  }

  async function json(response: Response): Promise<Record<string, unknown>> {
    try {
      return object(await response.json());
    } catch {
      throw unavailable();
    }
  }

  async function authenticate(): Promise<string> {
    try {
      importedKey ??= crypto.subtle.importKey(
        "pkcs8", credentials.key, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"],
      );
      const key = await importedKey;
      const now = Math.floor(Date.now() / 1000);
      const header = encodeClaims({ alg: "RS256", typ: "JWT", ...(credentials.kid && { kid: credentials.kid }) });
      const claims = encodeClaims({
        iss: credentials.email, aud: oauthUrl, scope: androidPublisherScope, iat: now, exp: now + 3600,
      });
      const signingInput = header + "." + claims;
      const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, encoder.encode(signingInput));
      const response = await askGoogle(oauthUrl, {
        method: "POST",
        body: new URLSearchParams({
          grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
          assertion: signingInput + "." + urlBase64(new Uint8Array(signature)),
        }),
      });

      if (!response.ok) throw unavailable();
      const data = await json(response);
      if (
        typeof data.access_token !== "string" || !/^[A-Za-z0-9._~+/=-]{4,4096}$/.test(data.access_token)
        || typeof data.expires_in !== "number" || !Number.isSafeInteger(data.expires_in) || data.expires_in < 1
        || (data.token_type !== undefined && String(data.token_type).toLowerCase() !== "bearer")
      ) throw unavailable();
      cached = {
        accessToken: data.access_token,
        expiresAt: Date.now() + Math.max(0, Math.min(3600, data.expires_in) - 60) * 1000,
      };
      return cached.accessToken;
    } catch {
      throw unavailable();
    }
  }

  async function accessToken(): Promise<string> {
    if (cached && Date.now() < cached.expiresAt) return cached.accessToken;
    if (exchange) return exchange;
    exchange = authenticate();
    try {
      return await exchange;
    } finally {
      exchange = undefined;
    }
  }

  async function publisher(path: string, method = "GET"): Promise<Response> {
    const token = await accessToken();
    const call = (value: string) => askGoogle(publisherUrl + path, {
      method,
      headers: { Authorization: "Bearer " + value },
    });
    const response = await call(token);
    if (response.status !== 401) return response;
    if (cached?.accessToken === token) cached = undefined;
    return call(await accessToken());
  }

  function itemPath(product: GoogleProduct, token: string): string {
    if (!isGoogleProduct(product) || !isPlayToken(token)) throw new ApiError(400, "invalid_purchase");
    return "/purchases/products/" + encodeURIComponent(product) + "/tokens/" + encodeURIComponent(token);
  }

  return {
    async inspect(product, token) {
      const response = await publisher(itemPath(product, token));
      if ([400, 404, 410].includes(response.status)) return null;
      if (!response.ok) throw unavailable();
      const purchase = await json(response);
      if (
        typeof purchase.obfuscatedExternalAccountId !== "string"
        || !digestPattern.test(purchase.obfuscatedExternalAccountId)
        || (purchase.quantity !== undefined && purchase.quantity !== 1)
        || (purchase.productId !== undefined && purchase.productId !== product)
        || (purchase.purchaseToken !== undefined && purchase.purchaseToken !== token)
        || (purchase.purchaseState !== 0 && purchase.purchaseState !== 1 && purchase.purchaseState !== 2)
        || (purchase.consumptionState !== undefined && purchase.consumptionState !== 0 && purchase.consumptionState !== 1)
        || (purchase.refundableQuantity !== undefined && purchase.refundableQuantity !== 0 && purchase.refundableQuantity !== 1)
        || (purchase.purchaseState === 0 && purchase.consumptionState === undefined)
      ) return null;

      return {
        obfuscatedExternalAccountId: purchase.obfuscatedExternalAccountId,
        purchaseState: purchase.purchaseState,
        ...(purchase.consumptionState !== undefined && { consumptionState: purchase.consumptionState }),
        ...(purchase.refundableQuantity !== undefined && { refundableQuantity: purchase.refundableQuantity }),
      };
    },

    async consume(product, token) {
      const response = await publisher(itemPath(product, token) + ":consume", "POST");
      if (!response.ok) throw unavailable();
    },

    async voided(startTime, pageToken) {
      if (
        startTime !== undefined
        && (!Number.isSafeInteger(startTime) || startTime < Date.now() - thirtyDaysMs || startTime > Date.now())
      ) throw new ApiError(400, "invalid_refund_window");
      if (pageToken !== undefined && !/^[A-Za-z0-9._~+/=-]{1,2048}$/.test(pageToken)) {
        throw new ApiError(400, "invalid_refund_cursor");
      }

      const args = new URLSearchParams({ type: "0", maxResults: String(pageSize) });
      if (pageToken) args.set("token", pageToken);
      else if (startTime !== undefined) args.set("startTime", String(startTime));

      const response = await publisher("/purchases/voidedpurchases?" + args);
      if (!response.ok) throw unavailable();
      const page = await json(response);
      if (
        page.voidedPurchases !== undefined
        && (!Array.isArray(page.voidedPurchases) || page.voidedPurchases.length > pageSize)
      ) throw unavailable();
      const tokens = Array.isArray(page.voidedPurchases) ? page.voidedPurchases : [];
      const nextPageToken = page.tokenPagination === undefined
        ? null : object(page.tokenPagination).nextPageToken ?? null;
      if (
        nextPageToken !== null
        && (typeof nextPageToken !== "string" || !/^[A-Za-z0-9._~+/=-]{1,2048}$/.test(nextPageToken))
      ) throw unavailable();

      return {
        tokens: tokens.map((row) => {
          const value = object(row).purchaseToken;
          if (!isPlayToken(value)) throw unavailable();
          return value;
        }),
        nextPageToken,
      };
    },
  };
}

/** Called only with an Auth-verified user and a server-derived installation digest. */
export async function settlePurchase(
  play: GooglePlay,
  store: BillingStore,
  { userId, installationHash, product, token }: PurchaseInput,
): Promise<PurchaseState> {
  if (!digestPattern.test(installationHash) || !isGoogleProduct(product) || !isPlayToken(token)) {
    throw new ApiError(400, "invalid_purchase");
  }

  const tokenHash = await tokenSha256(token);
  const receipt = await store.receipt(tokenHash);
  if (receipt && receipt.user_id !== null && (receipt.user_id !== userId || receipt.product_id !== product)) {
    return "invalid";
  }
  if (receipt?.state === "refunded" && receipt.user_id === userId) return "refunded";

  const order = await play.inspect(product, token);
  if (!order || order.obfuscatedExternalAccountId !== installationHash) return "invalid";
  if (receipt?.state === "refunded") return "refunded";
  if (order.purchaseState === 2) return "pending";
  if (order.purchaseState === 1 || order.refundableQuantity === 0) {
    await store.rpc<boolean>("bl_refund_google_purchase", { p_token_sha256: tokenHash });
    return order.purchaseState === 1 ? "canceled" : "refunded";
  }

  if (order.consumptionState === 1 && (!receipt || receipt.user_id !== userId)) return "invalid";
  if (order.consumptionState !== 0 && order.consumptionState !== 1) return "invalid";

  // The audited RPC atomically checks the binding, transitions the receipt, and credits at most once.
  const grant = await store.rpc<string>("bl_credit_google_purchase", {
    p_user_id: userId,
    p_installation_sha256: installationHash,
    p_product_id: product,
    p_token_sha256: tokenHash,
  });
  if (grant === "refunded" || grant === "not_linked" || grant === "conflict") return grant;
  if (grant !== "credited" && grant !== "already_credited") throw new ApiError(503, "billing_unavailable");

  if (order.consumptionState === 0) {
    try {
      await play.consume(product, token);
    } catch {
      // The provider may have applied the operation before the response was lost.
      const current = await play.inspect(product, token).catch(() => null);
      if (current?.obfuscatedExternalAccountId !== installationHash) return "processing";
      if (current.purchaseState === 1 || current.refundableQuantity === 0) {
        await store.rpc<boolean>("bl_refund_google_purchase", { p_token_sha256: tokenHash });
        return "refunded";
      }
      if (current.purchaseState !== 0 || current.consumptionState !== 1) return "processing";
    }
  }

  const consumed = await store.rpc<boolean>("bl_mark_google_consumed", { p_token_sha256: tokenHash });
  return consumed ? "confirmed" : "refunded";
}

export async function reconcileVoidedPurchases(
  play: GooglePlay,
  store: BillingStore,
  startTime?: number,
  pageToken?: string,
): Promise<{ processed: number; nextPageToken: string | null }> {
  const page = await play.voided(startTime, pageToken);
  let processed = 0;
  for (const token of new Set(page.tokens)) {
    const recorded = await store.rpc<boolean>("bl_refund_google_purchase", {
      p_token_sha256: await tokenSha256(token),
    });
    if (recorded) processed += 1;
  }
  return { processed, nextPageToken: page.nextPageToken };
}
