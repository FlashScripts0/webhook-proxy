import { Redis } from "@upstash/redis";
import { createHmac } from "crypto";

const redis = new Redis({
    url: process.env.UPSTASH_REDIS_REST_URL,
    token: process.env.UPSTASH_REDIS_REST_TOKEN,
});

const WEBHOOK_URL  = process.env.WEBHOOK_URL;
const SECRET_KEY   = process.env.SECRET_KEY;

const SIG_EXPIRY   = 10;   // signature valid for 10 seconds only
const RATE_LIMIT   = 5;    // max requests per IP per window
const WINDOW_SEC   = 10;   // rate limit window in seconds
const GLOBAL_LIMIT = 30;   // max requests globally per window
const BLOCK_SEC    = 300;  // IP block duration in seconds
const MAX_BODY     = 8000; // max body size in bytes

function getIP(req) {
    return req.headers["x-forwarded-for"]?.split(",")[0].trim()
        || req.headers["x-real-ip"]
        || req.socket?.remoteAddress
        || "unknown";
}

function jsonError(res, status, message) {
    return res.status(status).json({ error: message });
}

function isValidBody(body) {
    if (!body || typeof body !== "object") return false;
    if (!body.embeds && !body.content) return false;
    if (body.embeds && (!Array.isArray(body.embeds) || body.embeds.length > 10)) return false;
    return true;
}

function verifySignature(timestamp, signature, body) {
    const expected = createHmac("sha256", SECRET_KEY)
        .update(timestamp + "." + body)
        .digest("hex");
    return expected === signature;
}

export default async function handler(req, res) {
    if (req.method !== "POST") return jsonError(res, 405, "Method not allowed");

    // HMAC signature verification
    const timestamp = req.headers["x-timestamp"];
    const signature = req.headers["x-signature"];

    if (!timestamp || !signature) return jsonError(res, 401, "Missing signature");

    // Reject if timestamp is older than SIG_EXPIRY seconds
    const now = Math.floor(Date.now() / 1000);
    if (Math.abs(now - parseInt(timestamp)) > SIG_EXPIRY) return jsonError(res, 401, "Signature expired");

    // Verify HMAC
    const rawBody = JSON.stringify(req.body);
    if (!verifySignature(timestamp, signature, rawBody)) return jsonError(res, 401, "Invalid signature");

    // Replay attack prevention — each signature can only be used once
    const sigKey = `sig:${signature}`;
    const used = await redis.get(sigKey);
    if (used) return jsonError(res, 401, "Signature already used");
    await redis.set(sigKey, 1, { ex: SIG_EXPIRY });

    const ip = getIP(req);

    // Block check
    const blocked = await redis.get(`block:${ip}`);
    if (blocked) return jsonError(res, 429, "You are blocked.");

    // Per-IP rate limit
    const ipKey  = `rl:ip:${ip}`;
    const ipReqs = await redis.incr(ipKey);
    if (ipReqs === 1) await redis.expire(ipKey, WINDOW_SEC);
    if (ipReqs > RATE_LIMIT) {
        await redis.set(`block:${ip}`, 1, { ex: BLOCK_SEC });
        return jsonError(res, 429, "Rate limit exceeded. You have been blocked.");
    }

    // Global rate limit
    const globalReqs = await redis.incr("rl:global");
    if (globalReqs === 1) await redis.expire("rl:global", WINDOW_SEC);
    if (globalReqs > GLOBAL_LIMIT) return jsonError(res, 429, "Server busy. Try again later.");

    // Body size check
    if (rawBody.length > MAX_BODY) return jsonError(res, 413, "Payload too large.");

    // Body structure validation
    if (!isValidBody(req.body)) return jsonError(res, 400, "Invalid payload.");

    // Strip dangerous fields
    const { username, avatar_url, tts, ...safeBody } = req.body;

    // Forward to Discord
    try {
        const response = await fetch(WEBHOOK_URL + "?wait=true", {
            method:  "POST",
            headers: { "Content-Type": "application/json" },
            body:    JSON.stringify(safeBody),
        });

        if (response.status === 429) return jsonError(res, 429, "Discord rate limited.");

        const data = await response.json().catch(() => null);
        return res.status(response.status).json(data || { ok: true });
    } catch {
        return jsonError(res, 500, "Failed to forward request.");
    }
}
