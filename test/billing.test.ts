import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { createGooglePlay, isPlayToken, reconcileVoidedPurchases, settlePurchase } from "../src/billing.ts";
import type { BillingStore, GooglePlay, ReceiptState } from "../src/billing.ts";

const owner = "123e4567-e89b-42d3-a456-426614174000";
const installationHash = "a".repeat(64);
const token = "provider-test-fixture-010203";
const tokenHash = createHash("sha256").update(token).digest("hex");
const order = { userId: owner, installationHash, product: "coins_500" as const, token };

function fixture() {
  const events: string[] = [];
  let receipt: Awaited<ReturnType<BillingStore["receipt"]>> = null;
  const state = { consumption: 0 as 0 | 1, purchase: 0 as 0 | 1 | 2, account: installationHash, failConsume: false };
  const store: BillingStore = {
    async receipt(hash) {
      assert.equal(hash, tokenHash);
      events.push("receipt");
      return receipt;
    },
    async rpc<T>(name: string, args: Record<string, unknown>) {
      assert.equal(args.p_token_sha256, tokenHash);
      events.push(name);
      if (name === "bl_credit_google_purchase") {
        assert.deepEqual(args, { p_user_id: owner, p_installation_sha256: installationHash, p_product_id: "coins_500",
          p_token_sha256: tokenHash });
        if (receipt) return "already_credited" as T;
        receipt = { user_id: owner, product_id: order.product, state: "verified" };
        return "credited" as T;
      }
      if (name === "bl_mark_google_consumed") {
        assert.ok(receipt);
        receipt.state = "consumed";
        return true as T;
      }
      if (name === "bl_refund_google_purchase") {
        const fresh = receipt?.state !== "refunded";
        receipt = { user_id: owner, product_id: order.product, state: "refunded" };
        return fresh as T;
      }
      throw new Error("unexpected SQL operation");
    },
  };
  const play: GooglePlay = {
    async inspect(product, purchaseToken) {
      assert.equal(product, order.product);
      assert.equal(purchaseToken, token);
      events.push("inspect");
      return { obfuscatedExternalAccountId: state.account,
        purchaseState: state.purchase, consumptionState: state.consumption };
    },
    async consume(product, purchaseToken) {
      assert.equal(product, order.product);
      assert.equal(purchaseToken, token);
      assert.equal(receipt?.state, "verified", "consume must follow a durable credit");
      events.push("consume");
      if (state.failConsume) throw new Error("provider timeout in fixture");
      state.consumption = 1;
    },
    async voided() {
      return { tokens: [token, token], nextPageToken: "next" };
    },
  };
  return {
    events, state, play, store,
    existing(status: ReceiptState, user = owner) {
      receipt = { user_id: user, product_id: order.product, state: status };
    },
  };
}

test("Google Play credit is committed before consumption and retries remain idempotent", async () => {
  const f = fixture();
  assert.equal(await settlePurchase(f.play, f.store, order), "confirmed");
  assert.deepEqual(f.events, ["receipt", "inspect", "bl_credit_google_purchase", "consume", "bl_mark_google_consumed"]);
  f.events.length = 0;
  assert.equal(await settlePurchase(f.play, f.store, order), "confirmed");
  assert.deepEqual(f.events, ["receipt", "inspect", "bl_credit_google_purchase", "bl_mark_google_consumed"]);
});

test("foreign installations, another user's receipt, and unknown consumed receipts never grant currency", async () => {
  const f = fixture();
  f.state.account = "b".repeat(64);
  assert.equal(await settlePurchase(f.play, f.store, order), "invalid");
  assert.deepEqual(f.events, ["receipt", "inspect"]);

  f.events.length = 0;
  f.state.account = installationHash;
  f.state.consumption = 1;
  assert.equal(await settlePurchase(f.play, f.store, order), "invalid");
  assert.deepEqual(f.events, ["receipt", "inspect"]);

  f.events.length = 0;
  f.existing("verified", "another-player");
  assert.equal(await settlePurchase(f.play, f.store, order), "invalid");
  assert.deepEqual(f.events, ["receipt"]);
  assert.equal(isPlayToken(token + "\n"), false);
});

test("pending and canceled purchases never grant currency", async () => {
  const f = fixture();
  f.state.purchase = 2;
  assert.equal(await settlePurchase(f.play, f.store, order), "pending");
  assert.deepEqual(f.events, ["receipt", "inspect"]);
  f.events.length = 0;
  f.state.purchase = 1;
  assert.equal(await settlePurchase(f.play, f.store, order), "canceled");
  assert.deepEqual(f.events, ["receipt", "inspect", "bl_refund_google_purchase"]);
});

test("lost consumption can be recovered without a second credit or local token storage", async () => {
  const f = fixture();
  f.state.failConsume = true;
  assert.equal(await settlePurchase(f.play, f.store, order), "processing");
  assert.deepEqual(f.events, ["receipt", "inspect", "bl_credit_google_purchase", "consume", "inspect"]);
  f.events.length = 0;
  f.state.failConsume = false;
  f.state.consumption = 1;
  assert.equal(await settlePurchase(f.play, f.store, order), "confirmed");
  assert.deepEqual(f.events, ["receipt", "inspect", "bl_credit_google_purchase", "bl_mark_google_consumed"]);
});

test("voided purchases are read by the trusted Google gateway and replay without a second refund", async () => {
  const f = fixture();
  assert.deepEqual(await reconcileVoidedPurchases(f.play, f.store), { processed: 1, nextPageToken: "next" });
  assert.deepEqual(await reconcileVoidedPurchases(f.play, f.store), { processed: 0, nextPageToken: "next" });
  assert.equal(await settlePurchase(f.play, f.store, order), "refunded");
  assert.deepEqual(f.events, ["bl_refund_google_purchase", "bl_refund_google_purchase", "receipt"]);
});

test("OAuth exchange uses a real RS256 assertion and calls only fixed Google API hosts", async () => {
  const { privateKey, publicKey } = await crypto.subtle.generateKey({
    name: "RSASSA-PKCS1-v1_5",
    hash: "SHA-256",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
  }, true, ["sign", "verify"]);
  const pem = Buffer.from(await crypto.subtle.exportKey("pkcs8", privateKey)).toString("base64");
  const calls: string[] = [];
  let responseQuantity = 1;
  const serviceAccount = JSON.stringify({
    client_email: "billing-test@isolated-test.iam.gserviceaccount.com",
    private_key: "-----BEGIN PRIVATE KEY-----\n" + pem + "\n-----END PRIVATE KEY-----\n",
    private_key_id: "generated-only-for-test",
  });
  const play = createGooglePlay(serviceAccount, async (input, init) => {
    const url = new URL(String(input));
    calls.push(url.hostname);
    assert.equal(init?.redirect, "error");
    if (url.hostname === "oauth2.googleapis.com") {
      assert.equal(url.pathname, "/token");
      assert.equal(init?.method, "POST");
      assert.ok(init?.body instanceof URLSearchParams);
      assert.equal(init.body.get("grant_type"), "urn:ietf:params:oauth:grant-type:jwt-bearer");
      const [header, claims, signature] = init.body.get("assertion")!.split(".");
      const verified = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5", publicKey, Buffer.from(signature!, "base64url"),
        new TextEncoder().encode(header + "." + claims),
      );
      assert.equal(verified, true);
      const decodedHeader = JSON.parse(Buffer.from(header!, "base64url").toString());
      const decoded = JSON.parse(Buffer.from(claims!, "base64url").toString());
      assert.equal(decodedHeader.alg, "RS256");
      assert.equal(decoded.iss, "billing-test@isolated-test.iam.gserviceaccount.com");
      assert.equal(decoded.aud, "https://oauth2.googleapis.com/token");
      assert.equal(decoded.scope, "https://www.googleapis.com/auth/androidpublisher");
      assert.equal(decoded.exp - decoded.iat, 3600);
      return Response.json({ access_token: "in-memory-fixture", expires_in: 3600, token_type: "Bearer" });
    }
    assert.equal(url.hostname, "androidpublisher.googleapis.com");
    assert.match(url.pathname, /^\/androidpublisher\/v3\/applications\/com\.bolinhalouca\.game\/purchases\//);
    assert.equal(new Headers(init?.headers).get("authorization"), "Bearer in-memory-fixture");
    if (url.pathname.endsWith(":consume")) {
      assert.equal(init?.method, "POST");
      return new Response(null, { status: 204 });
    }
    if (url.pathname.endsWith("voidedpurchases")) {
      assert.equal(url.searchParams.get("type"), "0");
      assert.equal(url.searchParams.get("maxResults"), "20");
      assert.equal(url.searchParams.get("token"), "fixture-page");
      return Response.json({ voidedPurchases: [{ purchaseToken: token }],
        tokenPagination: { nextPageToken: "fixture-next" } });
    }
    return Response.json({ purchaseState: 0, consumptionState: 0,
      obfuscatedExternalAccountId: installationHash, productId: order.product, purchaseToken: token,
      quantity: responseQuantity });
  });
  assert.deepEqual(await play.inspect(order.product, token), {
    purchaseState: 0, consumptionState: 0, obfuscatedExternalAccountId: installationHash,
  });
  responseQuantity = 2;
  assert.equal(await play.inspect(order.product, token), null);
  await play.consume(order.product, token);
  assert.deepEqual(await play.voided(undefined, "fixture-page"),
    { tokens: [token], nextPageToken: "fixture-next" });
  assert.equal(calls.filter((host) => host === "oauth2.googleapis.com").length, 1);
});
