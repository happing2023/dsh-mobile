import { env, exports as workers } from "cloudflare:workers";
import { runInDurableObject, runDurableObjectAlarm } from "cloudflare:test";
import { expect, it, vi, afterEach } from "vite-plus/test";
import { randomBytes, generateKeyPairSync, sign } from "node:crypto";
import { Buffer } from "node:buffer";
import { command, grant, challenge, hash, now, seal, openBinding } from "../src/auth.ts";
import type { Command, Enrollment, Binding } from "../src/auth.ts";
const random = () => randomBytes(32).toString("hex");
const b: Binding = {
	profileId: "phone",
	type: "push-register",
	deviceToken: random(),
	sessionId: "a",
};
afterEach(() => {
	vi.unstubAllGlobals();
});
async function fixture() {
	const pair = generateKeyPairSync("ed25519");
	const pub = Buffer.from(pair.publicKey.export({ format: "jwk" }).x ?? "", "base64url");
	const gateway = hash(pub),
		device = random();
	const v: Enrollment = {
		gateway,
		device,
		keyId: "simulator",
		challenge: challenge(env, gateway, device),
		snapshot: b,
	};
	const stub = workers.GatewayVault.getByName(gateway);
	const post = vi.fn(
		async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 200 }),
	);
	vi.stubGlobal("fetch", post);
	const cmd: Command = {
		op: "send",
		event: "completed",
		sessionId: "a",
		eventId: "first",
		nonce: random(),
		timestamp: now(),
		device,
		subscription: grant(env, v),
	};
	const payload = JSON.stringify(v);
	expect(await stub.register(payload, "", "simulator")).toBe(200);
	const send = (args: Partial<Command> = {}) => stub.execute(gateway, { ...cmd, ...args });
	return {
		v,
		stub,
		cmd,
		payload,
		send,
		post,
		request: (bad = false) => {
			const body = JSON.stringify(cmd);
			return workers.default.fetch("https://push-dev.whaleness.cc/v2/push", {
				method: "POST",
				body,
				headers: {
					"x-push-key": pub.toString("hex"),
					"x-push-signature": sign(
						null,
						Buffer.from(body + (bad ? "x" : "")),
						pair.privateKey,
					).toString("hex"),
				},
			});
		},
	};
}
it("rejects invalid signatures, duplicate challenges, replayed nonces and wrong scopes", async () => {
	const f = await fixture();
	expect(await f.stub.register(f.payload, "", "simulator")).toBe(409);
	expect((await f.request(true)).status).toBe(401);
	expect(await f.send({ sessionId: "b" })).toBe(403);
	expect((await f.request()).status).toBe(204);
	expect((await f.request()).status).toBe(409);
	expect(f.post).toHaveBeenCalledTimes(1);
});
it("reserves a single delivery under contention, enforces device quotas and revokes", async () => {
	const { send, post } = await fixture();
	await Promise.all(Array.from({ length: 12 }, () => send({ nonce: random() })));
	expect(post).toHaveBeenCalledTimes(1);
	for (let i = 0; i < 9; i++) {
		expect(await send({ eventId: String(i), nonce: random() })).toBe(204);
	}
	expect(await send({ eventId: "limited", nonce: random() })).toBe(429);
	expect(await send({ event: "approval", eventId: "urgent", nonce: random() })).toBe(204);
	expect(await send({ op: "revoke", nonce: random() })).toBe(204);
	expect(await send({ eventId: "after", nonce: random() })).toBe(410);
	expect(post).toHaveBeenCalledTimes(11);
});
it("local-only cancels queued alerts and activity updates until a fresh registration", async () => {
	const { stub, send, post, v } = await fixture();
	post.mockResolvedValueOnce(new Response(null, { status: 503 }));
	expect(await send()).toBe(202);
	const change = (snapshot: Enrollment["snapshot"]) => ({
		...v,
		challenge: challenge(env, v.gateway, v.device),
		snapshot,
	});
	const off = change({ type: "push-unregister" });
	expect(await stub.register(JSON.stringify(off), "", "simulator")).toBe(200);
	await runInDurableObject(stub, (_, ctx) => {
		expect(ctx.storage.sql.exec("SELECT count(*) n FROM jobs WHERE due IS NOT NULL").one().n).toBe(
			0,
		);
	});
	for (const event of ["question", "test", "progress"] as const) {
		expect(await send({ event, nonce: random() })).toBe(410);
	}
	expect(post).toHaveBeenCalledTimes(1);
	const on = change(b);
	expect(await stub.register(JSON.stringify(on), "", "simulator")).toBe(200);
	expect(await send({ op: "revoke", nonce: random() })).toBe(410);
	expect(await send({ eventId: "new", subscription: grant(env, on), nonce: random() })).toBe(204);
	expect(post).toHaveBeenCalledTimes(2);
});
it("retries transient errors from persisted jobs", async () => {
	const { stub, send, post } = await fixture();
	post.mockResolvedValueOnce(new Response(null, { status: 503 }));
	expect(await send()).toBe(202);
	await runInDurableObject(stub, (_, ctx) => {
		ctx.storage.sql.exec("UPDATE jobs SET due=0");
	});
	await runDurableObjectAlarm(stub);
	expect(await send({ nonce: random() })).toBe(204);
	expect(post).toHaveBeenCalledTimes(2);
});
it("seals tokens with the subscription as authenticated data", () => {
	const box = seal(env, "a", b);
	expect(box).not.toContain(b.deviceToken);
	expect(openBinding(env, "a", box)).toEqual(b);
	expect(() => openBinding(env, "b", box)).toThrow();
});

it("enforces the 10-second test cooldown and rolling gateway limit", async () => {
	const { send, stub, post } = await fixture();
	const test = { event: "test", sessionId: "test", eventId: crypto.randomUUID() } as const;
	expect(await send(test)).toBe(204);
	expect(await send({ ...test, nonce: random(), eventId: crypto.randomUUID() })).toBe(429);
	await runInDurableObject(stub, (_, ctx) => {
		ctx.storage.sql.exec(
			`WITH RECURSIVE seq(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM seq WHERE x<299)
 INSERT INTO jobs SELECT x,'other','other',?,'completed','',NULL,1,204 FROM seq`,
			now() - 3600,
		);
	});
	expect(await send({ nonce: random() })).toBe(429);
	expect(await send({ event: "question", nonce: random() })).toBe(204);
	expect(post).toHaveBeenCalledTimes(2);
});
it("cancels a scheduled retry on revocation and drops ciphertext on APNs 410", async () => {
	const f = await fixture();
	f.post.mockResolvedValueOnce(new Response(null, { status: 503 }));
	expect(await f.send()).toBe(202);
	expect(await f.send({ op: "revoke", nonce: random() })).toBe(204);
	await runDurableObjectAlarm(f.stub);
	expect(f.post).toHaveBeenCalledTimes(1);
	const g = await fixture();
	g.post.mockResolvedValueOnce(new Response(null, { status: 410 }));
	expect(await g.send()).toBe(410);
	expect(await g.send({ nonce: random(), eventId: "next" })).toBe(410);
	expect(
		await runInDurableObject(
			g.stub,
			(_, ctx) => ctx.storage.sql.exec("SELECT box FROM devices").one().box,
		),
	).toBe("");
});
it("blocks invalid registration before using the gateway database", async () => {
	const gateway = random(),
		device = random();
	const payload = JSON.stringify({
		gateway,
		device,
		keyId: "simulator",
		challenge: challenge(env, gateway, device),
		snapshot: b,
	});
	const request = await workers.default.fetch("https://push-dev.whaleness.cc/v2/register", {
		method: "POST",
		body: JSON.stringify({ payload, proof: "invalid" }),
	});
	expect(request.status).toBe(401);
});

it("rotates without resetting deduplication or extending Live Activities", async () => {
	const { stub, send, v, post } = await fixture();
	expect(await send()).toBe(204);
	const next = {
		...v,
		challenge: challenge(env, v.gateway, v.device),
		snapshot: { ...b, activityToken: random() },
	};
	expect(await stub.register(JSON.stringify(next), "", "simulator")).toBe(200);
	expect(await send({ op: "revoke", nonce: random() })).toBe(410);
	expect(await send({ nonce: random() })).toBe(410);
	const subscription = grant(env, next);
	expect(await send({ subscription, nonce: random() })).toBe(204);
	expect(post).toHaveBeenCalledTimes(1);
	await runInDurableObject(stub, (_, ctx) => {
		const sql = ctx.storage.sql;
		const row = sql.exec("SELECT expires,activity_until FROM devices").one();
		expect(Number(row.expires) - now()).toBeCloseTo(30 * 86_400, -1);
		expect(Number(row.activity_until) - now()).toBeCloseTo(8 * 3600, -1);
		sql.exec("UPDATE devices SET activity_until=0");
	});
	await runDurableObjectAlarm(stub);
	expect(await send({ subscription, nonce: random(), eventId: "second" })).toBe(204);
	expect(post).toHaveBeenCalledTimes(2);
	await runInDurableObject(stub, (_, ctx) => {
		ctx.storage.sql.exec("UPDATE devices SET expires=0");
	});
	expect(await send({ subscription, nonce: random() })).toBe(410);
});

it("sends alerts for all sessions but updates only the App's tracked activity", async () => {
	const { stub, send, v, post } = await fixture();
	const next: Enrollment = {
		...v,
		challenge: challenge(env, v.gateway, v.device),
		snapshot: {
			type: "push-register",
			scope: "all",
			profileId: "phone",
			deviceToken: b.deviceToken,
			activitySessionId: "phone-session",
			activityToken: random(),
		},
	};
	expect(await stub.register(JSON.stringify(next), "", "simulator")).toBe(200);
	const subscription = grant(env, next);
	expect(await send({ subscription, sessionId: "web", event: "completed", nonce: random() })).toBe(
		204,
	);
	expect(post).toHaveBeenCalledTimes(1);
	expect(
		await send({ subscription, sessionId: "phone-session", event: "question", nonce: random() }),
	).toBe(204);
	expect(post).toHaveBeenCalledTimes(3);
	expect(
		await send({
			subscription,
			sessionId: "web",
			event: "approval",
			eventId: "another",
			nonce: random(),
		}),
	).toBe(204);
	expect(post).toHaveBeenCalledTimes(4);
});

async function tracked() {
	const f = await fixture();
	const { stub, v } = f;
	const next: Enrollment = {
		...v,
		challenge: challenge(env, v.gateway, v.device),
		snapshot: {
			type: "push-register",
			scope: "all",
			profileId: "phone",
			deviceToken: b.deviceToken,
			activitySessionId: "a",
			activityToken: random(),
		},
	};
	expect(await stub.register(JSON.stringify(next), "", "simulator")).toBe(200);
	const args = {
		subscription: grant(env, next),
		event: "progress",
		progress: { kind: "message", step: 3, characters: 5 },
	} as const;
	return { ...f, args };
}

it("restricts progress to a single live activity, filters fields and budgets separately", async () => {
	const { cmd, send, post, args } = await tracked();
	expect(command({ ...cmd, ...args })).toBe(true);
	for (const progress of [
		{ kind: "__proto__" },
		{ kind: "message", text: "private" },
		{ kind: "command", characters: 1 },
		{ kind: "tool", step: -1 },
		{ kind: "message", characters: 1.2 },
	]) {
		expect(command({ ...cmd, ...args, progress })).toBe(false);
	}
	expect(command({ ...cmd, progress: args.progress })).toBe(false);
	expect(await send({ ...args, sessionId: "other" })).toBe(205);
	expect(await send({ ...args, timestamp: now() - 25 })).toBe(400);
	expect(await send(args)).toBe(204);
	expect(await send(args)).toBe(409);
	expect(await send({ ...args, nonce: random() })).toBe(204);
	expect(await send({ ...args, nonce: random(), eventId: "second" })).toBe(429);
	expect(post).toHaveBeenCalledTimes(1);
	const init = post.mock.calls[0][1];
	const headers = new Headers(init?.headers);
	expect(headers.get("apns-push-type")).toBe("liveactivity");
	expect(headers.get("apns-priority")).toBe("5");
	expect(String(init?.body)).toContain("第 3 步 · 已生成 5 字");
	expect(String(init?.body)).not.toContain("alert");
	expect(
		await send({
			subscription: args.subscription,
			event: "completed",
			eventId: "end",
			nonce: random(),
		}),
	).toBe(204);
	expect(await send({ ...args, eventId: "late", nonce: random() })).toBe(205);
	expect(post).toHaveBeenCalledTimes(3);
});
it("drops only the expired activity on APNs 410", async () => {
	const { send, post, args } = await tracked();
	post.mockResolvedValueOnce(new Response(null, { status: 410 }));
	expect(await send(args)).toBe(205);
	expect(await send({ ...args, nonce: random() })).toBe(205);
	expect(await send({ subscription: args.subscription, eventId: "next", nonce: random() })).toBe(
		204,
	);
	expect(post).toHaveBeenCalledTimes(2);
	expect(new Headers(post.mock.calls[1][1]?.headers).get("apns-push-type")).toBe("alert");
});

it("keeps approvals available at the daily progress cap and cleans up without retrying stages", async () => {
	const { stub, send, args, post } = await tracked();
	await runInDurableObject(stub, (_, ctx) => {
		ctx.storage.sql.exec(
			`WITH RECURSIVE seq(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM seq WHERE x<2000)
   INSERT INTO progress SELECT x,'other',? FROM seq`,
			now() - 3600,
		);
	});
	expect(await send(args)).toBe(429);
	expect(
		await send({
			subscription: args.subscription,
			event: "approval",
			eventId: "approval",
			nonce: random(),
		}),
	).toBe(204);
	expect(post).toHaveBeenCalledTimes(2);
	await runInDurableObject(stub, (_, ctx) => {
		ctx.storage.sql.exec("UPDATE progress SET created=0");
	});
	await runDurableObjectAlarm(stub);
	await runInDurableObject(stub, (_, ctx) => {
		expect(ctx.storage.sql.exec("SELECT count(*) n FROM progress").one().n).toBe(0);
	});
	post.mockResolvedValueOnce(new Response(null, { status: 503 }));
	expect(await send({ ...args, nonce: random() })).toBe(502);
	await runDurableObjectAlarm(stub);
	expect(post).toHaveBeenCalledTimes(3);
});

const preview = [188, 512, 16, 100, 22, 86].map((n) => "x".repeat(n)).join(".");
it("accepts ciphertext only on ordinary alerts, never on live updates", async () => {
	const { cmd, send, args, post } = await tracked();
	expect(command({ ...cmd, preview })).toBe(true);
	expect(command({ ...cmd, source: { name: "secret" } })).toBe(false);
	expect(command({ ...cmd, preview: "plaintext" })).toBe(false);
	expect(command({ ...cmd, ...args, preview })).toBe(false);
	expect(await send({ subscription: args.subscription, preview })).toBe(204);
	expect(post).toHaveBeenCalledTimes(2);
	const alert = String(post.mock.calls[0][1]?.body);
	expect(alert).toContain(preview);
	expect(alert).toContain('"mutable-content":1');
	const live = String(post.mock.calls[1][1]?.body);
	expect(live).not.toContain(preview);
	expect(live).not.toContain("mutable-content");
});
it("relays ciphertext unchanged across retries and clears it afterwards", async () => {
	const { stub, send, post } = await fixture();
	post.mockResolvedValueOnce(new Response(null, { status: 503 }));
	expect(await send({ event: "completed", preview })).toBe(202);
	await runInDurableObject(stub, (_, ctx) => {
		expect(ctx.storage.sql.exec("SELECT data FROM jobs").one().data).toContain(preview);
		ctx.storage.sql.exec("UPDATE jobs SET due=0");
	});
	await runDurableObjectAlarm(stub);
	expect(String(post.mock.calls[1][1]?.body)).toContain(preview);
	await runInDurableObject(stub, (_, ctx) => {
		expect(ctx.storage.sql.exec("SELECT data FROM jobs").one().data).toBe("");
	});
});

it("recovers a lost enrollment only after re-attestation and proof of ownership", async () => {
	const gateway = random(),
		device = random(),
		secret = random();
	const stub = workers.GatewayVault.getByName(gateway);
	const fresh = (recovery: string): Enrollment => ({
		gateway,
		device,
		recovery,
		keyId: random(),
		challenge: challenge(env, gateway, device),
		snapshot: b,
	});
	const initial = fresh(secret);
	// Simulate the public key passed to the vault after edge verification.
	const register = (v: Enrollment) => stub.register(JSON.stringify(v), "", "verified");
	expect(await stub.register(JSON.stringify(initial), "invalid")).toBe(410);
	expect(await register(initial)).toBe(200);
	const wrong = fresh(random());
	expect(await register(wrong)).toBe(409);
	expect(
		await register({
			...wrong,
			challenge: challenge(env, gateway, device),
			snapshot: { type: "push-unregister" },
		}),
	).toBe(409);
	const next = fresh(secret);
	expect(await register(next)).toBe(200);
	expect(await register(initial)).toBe(409);
	expect(await stub.register(JSON.stringify(initial), "stale")).toBe(410);
	const row = await runInDurableObject(stub, (_, ctx) =>
		ctx.storage.sql.exec("SELECT recovery,active FROM devices").one(),
	);
	expect(row.recovery).toBe(hash(secret));
	expect(row.active).toBe(hash(grant(env, next)));
	expect(await register({ ...fresh(secret), snapshot: { type: "push-unregister" } })).toBe(200);
	expect(
		await runInDurableObject(
			stub,
			(_, ctx) => ctx.storage.sql.exec("SELECT box FROM devices").one().box,
		),
	).toBe("");
});
it("requires App Attest even for requests claiming to recover a lost enrollment", async () => {
	const gateway = random(),
		device = random();
	const payload = JSON.stringify({
		gateway,
		device,
		challenge: challenge(env, gateway, device),
		snapshot: b,
		keyId: random(),
		recovery: random(),
		resume: true,
	});
	const res = await workers.default.fetch("https://push-dev.whaleness.cc/v2/register", {
		method: "POST",
		body: JSON.stringify({ payload, proof: "invalid" }),
	});
	expect(res.status).toBe(401);
});
it("keeps challenge budgets separate behind a shared address", async () => {
	const gateway = random();
	for (let i = 0; i < 25; i++) {
		const res = await workers.default.fetch("https://push-dev.whaleness.cc/v2/challenge", {
			method: "POST",
			body: JSON.stringify({ gateway, device: random() }),
		});
		expect(res.status).toBe(200);
	}
});
it("counts only active devices and reserves approvals after a burst", async () => {
	const { stub, send, cmd, v } = await fixture();
	await runInDurableObject(stub, (_, ctx) => {
		const sql = ctx.storage.sql;
		sql.exec(
			"WITH RECURSIVE seq(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM seq WHERE x<64) INSERT INTO devices(id,device,box,expires) SELECT x,x,'',? FROM seq",
			now() + 500,
		);
		sql.exec(
			"WITH RECURSIVE seq(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM seq WHERE x<10) INSERT INTO jobs SELECT x,'other',?,?,'completed','',NULL,1,204 FROM seq",
			cmd.device,
			now(),
		);
	});
	const another = { ...v, device: random() };
	another.challenge = challenge(env, v.gateway, another.device);
	expect(await stub.register(JSON.stringify(another), "", "simulator")).toBe(200);
	expect(await send()).toBe(429);
	expect(await send({ event: "approval", nonce: random() })).toBe(204);
	expect(
		await send({ device: another.device, subscription: grant(env, another), nonce: random() }),
	).toBe(204);
});
