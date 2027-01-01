// Trigvo workflows API. One AWS Lambda function behind a Function URL.
// Signed-in routes check the visitor's Cognito login token. The /hooks/... route is public: it is what starts a workflow.
//
// Environment variables (set in the Lambda console):
//   TABLE_NAME    DynamoDB table with partition key "userId" (String) and sort key "workflowId" (String)
//   USER_POOL_ID  for example ap-northeast-1_AbCdEfGhI
//   CLIENT_ID     the Cognito app client ID the website uses
//   FROM_EMAIL    an address verified in Amazon SES; workflow emails are sent from it
import { DynamoDBClient, GetItemCommand, PutItemCommand, QueryCommand, DeleteItemCommand, UpdateItemCommand } from "@aws-sdk/client-dynamodb";
import { SESv2Client, SendEmailCommand } from "@aws-sdk/client-sesv2";
import { createPublicKey, verify as verifySignature, randomBytes } from "node:crypto";

const MAX_BODY = 64 * 1024, MAX_HOOK_BODY = 16 * 1024, MAX_STEPS = 30, MAX_WORKFLOWS = 50, MAX_RUNS_PER_DAY = 100;
const ID = /^[a-z0-9][a-z0-9-]{0,39}$/, TOKEN = /^[A-Za-z0-9_-]{40,50}$/;

const reply = (statusCode, data) => ({ statusCode, headers: { "content-type": "application/json", "cache-control": "no-store" }, body: JSON.stringify(data) });
const decode = (part) => JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
const bodyText = (event) => (event.isBase64Encoded ? Buffer.from(event.body || "", "base64").toString("utf8") : event.body || "");

// Replaces {{name}} with values from the incoming data. Plain text only.
export function fillTemplate(text, data) {
  return String(text || "").replace(/\{\{\s*([A-Za-z0-9_]+)\s*\}\}/g, (_, k) => (data[k] === undefined || data[k] === null ? "" : String(data[k]).slice(0, 500)));
}

// Keeps only simple top-level values from whatever was sent to the webhook.
export function readPayload(text, contentType) {
  let raw = {};
  try {
    if (/json/i.test(contentType || "") || /^\s*\{/.test(text)) raw = JSON.parse(text || "{}");
    else if (/x-www-form-urlencoded/i.test(contentType || "")) raw = Object.fromEntries(new URLSearchParams(text));
    else if (text) raw = { body: text };
  } catch { raw = { body: text }; }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) raw = { body: String(text) };
  const out = {};
  for (const [k, v] of Object.entries(raw).slice(0, 30)) {
    if (!/^[A-Za-z0-9_]{1,40}$/.test(k)) continue;
    if (["string", "number", "boolean"].includes(typeof v)) out[k] = String(v).slice(0, 500);
  }
  return out;
}

export function createHandler({ send, getJwks, sendEmail, env, now = () => Date.now(), makeToken = () => randomBytes(32).toString("base64url") }) {
  const issuer = () => `https://cognito-idp.${env.USER_POOL_ID.split("_")[0]}.amazonaws.com/${env.USER_POOL_ID}`;

  async function userFrom(headers) {
    const raw = headers.authorization || headers.Authorization || "";
    const token = raw.startsWith("Bearer ") ? raw.slice(7) : "";
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    let header, claims;
    try { header = decode(parts[0]); claims = decode(parts[1]); } catch { return null; }
    if (header.alg !== "RS256") return null;
    const keys = await getJwks(issuer());
    const jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) return null;
    const ok = verifySignature("RSA-SHA256", Buffer.from(parts[0] + "." + parts[1]), createPublicKey({ key: jwk, format: "jwk" }), Buffer.from(parts[2], "base64url"));
    if (!ok) return null;
    if (claims.iss !== issuer() || claims.aud !== env.CLIENT_ID || claims.token_use !== "id") return null;
    if (typeof claims.exp !== "number" || claims.exp * 1000 <= now()) return null;
    if (typeof claims.sub !== "string" || !claims.sub) return null;
    return { id: claims.sub, email: typeof claims.email === "string" ? claims.email.slice(0, 254) : "" };
  }

  function clean(body) {
    if (!body || typeof body !== "object" || Array.isArray(body)) return null;
    const name = typeof body.name === "string" ? body.name.trim().slice(0, 120) : "";
    if (!name) return null;
    if (!Array.isArray(body.steps) || body.steps.length > MAX_STEPS) return null;
    for (const step of body.steps) {
      if (!step || typeof step !== "object" || Array.isArray(step) || JSON.stringify(step).length > 4096) return null;
    }
    return { name, on: body.on === true, steps: body.steps };
  }

  const wfKey = (userId, id) => ({ userId: { S: userId }, workflowId: { S: id } });
  async function getWorkflow(userId, id) {
    const out = await send(new GetItemCommand({ TableName: env.TABLE_NAME, Key: wfKey(userId, id) }));
    if (!out.Item) return null;
    return { name: out.Item.name.S, on: out.Item.isOn?.BOOL === true, steps: JSON.parse(out.Item.steps.S), updatedAt: out.Item.updatedAt.S, hookToken: out.Item.hookToken?.S || "", ownerEmail: out.Item.ownerEmail?.S || "" };
  }
  function putWorkflow(userId, id, wf) {
    const Item = { ...wfKey(userId, id), name: { S: wf.name }, isOn: { BOOL: wf.on }, steps: { S: JSON.stringify(wf.steps) }, updatedAt: { S: wf.updatedAt } };
    if (wf.hookToken) Item.hookToken = { S: wf.hookToken };
    if (wf.ownerEmail) Item.ownerEmail = { S: wf.ownerEmail };
    return send(new PutItemCommand({ TableName: env.TABLE_NAME, Item }));
  }

  // One more run today for this workflow, or false when the daily limit is reached.
  async function countRun(userId, id) {
    const day = new Date(now()).toISOString().slice(0, 10);
    try {
      await send(new UpdateItemCommand({
        TableName: env.TABLE_NAME, Key: wfKey(`count#${userId}#${id}`, day),
        UpdateExpression: "ADD runCount :one", ConditionExpression: "attribute_not_exists(runCount) OR runCount < :max",
        ExpressionAttributeValues: { ":one": { N: "1" }, ":max": { N: String(MAX_RUNS_PER_DAY) } }
      }));
      return true;
    } catch (err) {
      if (err && err.name === "ConditionalCheckFailedException") return false;
      throw err;
    }
  }

  async function runWorkflow(userId, id, wf, trigger, data) {
    const results = [];
    let ok = true;
    for (let i = 0; i < wf.steps.length; i++) {
      const step = wf.steps[i], title = String(step.title || "Step " + (i + 1)).slice(0, 120);
      if (i === 0) { results.push({ title, status: "ok", detail: trigger === "test" ? "Started by a test run" : "Data received" }); continue; }
      if (!ok) { results.push({ title, status: "skipped", detail: "Skipped because an earlier step failed" }); continue; }
      if (step.type === "email") {
        if (!wf.ownerEmail) { ok = false; results.push({ title, status: "failed", detail: "Your account has no email address to send to." }); continue; }
        try {
          await sendEmail({
            to: wf.ownerEmail,
            subject: fillTemplate(step.subject || "Trigvo: your workflow ran", data).replace(/[\r\n]+/g, " ").slice(0, 200),
            text: fillTemplate(step.message || "Your workflow ran.", data).slice(0, 5000)
          });
          results.push({ title, status: "ok", detail: "Email sent to " + wf.ownerEmail });
        } catch (err) {
          ok = false; console.error(err);
          const sandbox = /not verified|sandbox/i.test(String(err && err.message));
          results.push({ title, status: "failed", detail: sandbox ? "AWS email is still in sandbox mode, so it can only send to verified addresses." : "The email could not be sent." });
        }
      } else {
        results.push({ title, status: "skipped", detail: "This step isn't connected yet" });
      }
    }
    const at = new Date(now()).toISOString();
    await send(new PutItemCommand({ TableName: env.TABLE_NAME, Item: {
      userId: { S: `runs#${userId}#${id}` }, workflowId: { S: at + "#" + makeToken().slice(0, 6) },
      at: { S: at }, trigger: { S: trigger }, ok: { BOOL: ok }, steps: { S: JSON.stringify(results) }
    } }));
    return { ok, at, trigger, steps: results };
  }

  return async function handler(event) {
    try {
      const method = event.requestContext?.http?.method || "GET";
      if (method === "OPTIONS") return { statusCode: 204, headers: {}, body: "" };
      const path = (event.rawPath || "/").replace(/\/+$/, "") || "/";
      const headers = event.headers || {};

      // ---- public: a webhook starts a workflow ----
      const hook = /^\/hooks\/([^/]+)$/.exec(path);
      if (hook) {
        if (method !== "POST") return reply(405, { error: "Send a POST request to this link." });
        if (!TOKEN.test(hook[1])) return reply(404, { error: "Unknown link." });
        const text = bodyText(event);
        if (text.length > MAX_HOOK_BODY) return reply(413, { error: "Too much data." });
        const link = await send(new GetItemCommand({ TableName: env.TABLE_NAME, Key: wfKey("hook#" + hook[1], "hook") }));
        if (!link.Item) return reply(404, { error: "Unknown link." });
        const ownerId = link.Item.ownerId.S, wfId = link.Item.wfId.S;
        const wf = await getWorkflow(ownerId, wfId);
        if (!wf || wf.hookToken !== hook[1]) return reply(404, { error: "Unknown link." });
        if (!wf.on) return reply(409, { error: "This workflow is turned off." });
        if (!(await countRun(ownerId, wfId))) return reply(429, { error: "Daily run limit reached." });
        const result = await runWorkflow(ownerId, wfId, wf, "webhook", readPayload(text, headers["content-type"] || headers["Content-Type"]));
        return reply(200, { ok: result.ok });
      }

      const match = /^\/workflows(?:\/([^/]+)(?:\/(hook|run|runs))?)?$/.exec(path);
      if (!match) return reply(404, { error: "Not found" });
      const user = await userFrom(headers);
      if (!user) return reply(401, { error: "Please log in again." });
      const id = match[1], sub = match[2];
      if (id !== undefined && !ID.test(id)) return reply(400, { error: "Bad workflow id." });

      if (!id && method === "GET") {
        const out = await send(new QueryCommand({
          TableName: env.TABLE_NAME, KeyConditionExpression: "userId = :u", ExpressionAttributeValues: { ":u": { S: user.id } },
          ProjectionExpression: "workflowId, #n, isOn, updatedAt", ExpressionAttributeNames: { "#n": "name" }, Limit: MAX_WORKFLOWS
        }));
        return reply(200, { workflows: (out.Items || []).map((i) => ({ id: i.workflowId.S, name: i.name?.S || "", on: i.isOn?.BOOL === true, updatedAt: i.updatedAt?.S || "" })) });
      }
      if (!id) return reply(405, { error: "Method not allowed" });

      if (sub === "hook" && method === "POST") {
        const wf = await getWorkflow(user.id, id);
        if (!wf) return reply(404, { error: "Save the workflow first." });
        if (!wf.hookToken) {
          wf.hookToken = makeToken();
          await send(new PutItemCommand({ TableName: env.TABLE_NAME, Item: { ...wfKey("hook#" + wf.hookToken, "hook"), ownerId: { S: user.id }, wfId: { S: id } } }));
          await putWorkflow(user.id, id, { ...wf, ownerEmail: user.email || wf.ownerEmail });
        }
        return reply(200, { hookToken: wf.hookToken });
      }

      if (sub === "run" && method === "POST") {
        const wf = await getWorkflow(user.id, id);
        if (!wf) return reply(404, { error: "Save the workflow first." });
        if (!(await countRun(user.id, id))) return reply(429, { error: "You've reached today's run limit for this workflow." });
        const text = bodyText(event);
        if (text.length > MAX_HOOK_BODY) return reply(413, { error: "Too much data." });
        return reply(200, await runWorkflow(user.id, id, { ...wf, ownerEmail: user.email || wf.ownerEmail }, "test", readPayload(text, "application/json")));
      }

      if (sub === "runs" && method === "GET") {
        const out = await send(new QueryCommand({
          TableName: env.TABLE_NAME, KeyConditionExpression: "userId = :u", ExpressionAttributeValues: { ":u": { S: `runs#${user.id}#${id}` } },
          ScanIndexForward: false, Limit: 15
        }));
        return reply(200, { runs: (out.Items || []).map((i) => ({ at: i.at.S, trigger: i.trigger.S, ok: i.ok.BOOL === true, steps: JSON.parse(i.steps.S) })) });
      }
      if (sub) return reply(405, { error: "Method not allowed" });

      if (method === "GET") {
        const wf = await getWorkflow(user.id, id);
        if (!wf) return reply(404, { error: "No saved workflow yet." });
        return reply(200, { id, name: wf.name, on: wf.on, steps: wf.steps, updatedAt: wf.updatedAt, hookToken: wf.hookToken });
      }

      if (method === "PUT") {
        const text = bodyText(event);
        if (text.length > MAX_BODY) return reply(413, { error: "That workflow is too large to save." });
        let body; try { body = JSON.parse(text); } catch { return reply(400, { error: "Bad JSON." }); }
        const wf = clean(body);
        if (!wf) return reply(400, { error: "That workflow can't be saved as it is." });
        const existing = await getWorkflow(user.id, id);
        if (!existing) {
          const count = await send(new QueryCommand({ TableName: env.TABLE_NAME, KeyConditionExpression: "userId = :u", ExpressionAttributeValues: { ":u": { S: user.id } }, Select: "COUNT" }));
          if ((count.Count || 0) >= MAX_WORKFLOWS) return reply(409, { error: "You've reached the workflow limit." });
        }
        const updatedAt = new Date(now()).toISOString();
        await putWorkflow(user.id, id, { ...wf, updatedAt, hookToken: existing?.hookToken || "", ownerEmail: user.email || existing?.ownerEmail || "" });
        return reply(200, { id, updatedAt });
      }

      if (method === "DELETE") {
        const existing = await getWorkflow(user.id, id);
        if (existing?.hookToken) await send(new DeleteItemCommand({ TableName: env.TABLE_NAME, Key: wfKey("hook#" + existing.hookToken, "hook") }));
        await send(new DeleteItemCommand({ TableName: env.TABLE_NAME, Key: wfKey(user.id, id) }));
        return reply(200, { id, deleted: true });
      }
      return reply(405, { error: "Method not allowed" });
    } catch (err) {
      console.error(err);
      return reply(500, { error: "Something went wrong on our side." });
    }
  };
}

// ---- real wiring (used by AWS Lambda) ----
const client = new DynamoDBClient({});
const mail = new SESv2Client({});
let cache = { at: 0, keys: [] };
async function getJwks(issuer) {
  if (Date.now() - cache.at < 60 * 60 * 1000 && cache.keys.length) return cache.keys;
  const res = await fetch(issuer + "/.well-known/jwks.json");
  if (!res.ok) throw new Error("Could not load Cognito keys: " + res.status);
  cache = { at: Date.now(), keys: (await res.json()).keys || [] };
  return cache.keys;
}
function sendEmail({ to, subject, text }) {
  if (!process.env.FROM_EMAIL) throw new Error("FROM_EMAIL is not set");
  return mail.send(new SendEmailCommand({
    FromEmailAddress: process.env.FROM_EMAIL, Destination: { ToAddresses: [to] },
    Content: { Simple: { Subject: { Data: subject, Charset: "UTF-8" }, Body: { Text: { Data: text, Charset: "UTF-8" } } } }
  }));
}
export const handler = createHandler({ send: (command) => client.send(command), getJwks, sendEmail, env: process.env });
