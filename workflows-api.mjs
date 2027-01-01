// Trigvo workflows API. One AWS Lambda function behind a Function URL.
// It checks the visitor's Cognito login token, then reads and writes that user's workflows in DynamoDB.
//
// Environment variables (set in the Lambda console):
//   TABLE_NAME    DynamoDB table with partition key "userId" (String) and sort key "workflowId" (String)
//   USER_POOL_ID  for example ap-northeast-1_AbCdEfGhI
//   CLIENT_ID     the Cognito app client ID the website uses
import { DynamoDBClient, GetItemCommand, PutItemCommand, QueryCommand, DeleteItemCommand } from "@aws-sdk/client-dynamodb";
import { createPublicKey, verify as verifySignature } from "node:crypto";

const MAX_BODY = 64 * 1024, MAX_STEPS = 30, MAX_WORKFLOWS = 50;
const ID = /^[a-z0-9][a-z0-9-]{0,39}$/;

const reply = (statusCode, data) => ({ statusCode, headers: { "content-type": "application/json", "cache-control": "no-store" }, body: JSON.stringify(data) });
const decode = (part) => JSON.parse(Buffer.from(part, "base64url").toString("utf8"));

export function createHandler({ send, getJwks, env, now = () => Date.now() }) {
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
    return { id: claims.sub };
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

  return async function handler(event) {
    try {
      const method = event.requestContext?.http?.method || "GET";
      if (method === "OPTIONS") return { statusCode: 204, headers: {}, body: "" };
      const path = (event.rawPath || "/").replace(/\/+$/, "") || "/";
      const match = /^\/workflows(?:\/([^/]+))?$/.exec(path);
      if (!match) return reply(404, { error: "Not found" });

      const user = await userFrom(event.headers || {});
      if (!user) return reply(401, { error: "Please log in again." });
      const id = match[1];
      if (id !== undefined && !ID.test(id)) return reply(400, { error: "Bad workflow id." });
      const key = { userId: { S: user.id }, workflowId: { S: id || "" } };

      if (!id && method === "GET") {
        const out = await send(new QueryCommand({
          TableName: env.TABLE_NAME, KeyConditionExpression: "userId = :u", ExpressionAttributeValues: { ":u": { S: user.id } },
          ProjectionExpression: "workflowId, #n, isOn, updatedAt", ExpressionAttributeNames: { "#n": "name" }, Limit: MAX_WORKFLOWS
        }));
        return reply(200, { workflows: (out.Items || []).map((i) => ({ id: i.workflowId.S, name: i.name?.S || "", on: i.isOn?.BOOL === true, updatedAt: i.updatedAt?.S || "" })) });
      }
      if (!id) return reply(405, { error: "Method not allowed" });

      if (method === "GET") {
        const out = await send(new GetItemCommand({ TableName: env.TABLE_NAME, Key: key }));
        if (!out.Item) return reply(404, { error: "No saved workflow yet." });
        return reply(200, { id, name: out.Item.name.S, on: out.Item.isOn?.BOOL === true, steps: JSON.parse(out.Item.steps.S), updatedAt: out.Item.updatedAt.S });
      }

      if (method === "PUT") {
        const text = event.isBase64Encoded ? Buffer.from(event.body || "", "base64").toString("utf8") : event.body || "";
        if (text.length > MAX_BODY) return reply(413, { error: "That workflow is too large to save." });
        let body; try { body = JSON.parse(text); } catch { return reply(400, { error: "Bad JSON." }); }
        const wf = clean(body);
        if (!wf) return reply(400, { error: "That workflow can't be saved as it is." });
        const existing = await send(new GetItemCommand({ TableName: env.TABLE_NAME, Key: key, ProjectionExpression: "workflowId" }));
        if (!existing.Item) {
          const count = await send(new QueryCommand({ TableName: env.TABLE_NAME, KeyConditionExpression: "userId = :u", ExpressionAttributeValues: { ":u": { S: user.id } }, Select: "COUNT" }));
          if ((count.Count || 0) >= MAX_WORKFLOWS) return reply(409, { error: "You've reached the workflow limit." });
        }
        const updatedAt = new Date(now()).toISOString();
        await send(new PutItemCommand({ TableName: env.TABLE_NAME, Item: { ...key, name: { S: wf.name }, isOn: { BOOL: wf.on }, steps: { S: JSON.stringify(wf.steps) }, updatedAt: { S: updatedAt } } }));
        return reply(200, { id, updatedAt });
      }

      if (method === "DELETE") {
        await send(new DeleteItemCommand({ TableName: env.TABLE_NAME, Key: key }));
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
let cache = { at: 0, keys: [] };
async function getJwks(issuer) {
  if (Date.now() - cache.at < 60 * 60 * 1000 && cache.keys.length) return cache.keys;
  const res = await fetch(issuer + "/.well-known/jwks.json");
  if (!res.ok) throw new Error("Could not load Cognito keys: " + res.status);
  cache = { at: Date.now(), keys: (await res.json()).keys || [] };
  return cache.keys;
}
export const handler = createHandler({ send: (command) => client.send(command), getJwks, env: process.env });
