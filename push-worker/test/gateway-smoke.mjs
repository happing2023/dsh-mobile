import { attach } from "./gateway-fixture.mjs";
// Run with Node 24+ and the sibling gateway checkout. All APNs calls stay in-process.
import assert from "node:assert/strict";
import {
	createCipheriv,
	createDecipheriv,
	generateKeyPairSync,
	privateDecrypt,
	createHash,
	createPublicKey,
	publicEncrypt,
	randomBytes,
	verify,
} from "node:crypto";
import { createRequire } from "node:module";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { once } from "node:events";
import { createServer } from "node:http";
import { setTimeout as sleep } from "node:timers/promises";

const digest = (value) => createHash("sha256").update(value).digest("hex");
const waitFor = async (predicate) => {
	const expires = Date.now() + 4000;
	while (!predicate()) {
		assert.ok(Date.now() < expires, "gateway smoke timeout");
		await sleep(10);
	}
};

const base = resolve(process.argv[2] ?? "../../dsh-plugin-mobile-gateway");
const requireGateway = createRequire(join(base, "package.json"));
const WebSocket = requireGateway("ws");
const { createRegistry } = requireGateway("./lib/devices.js");
const { createTestConnection } = await import(pathToFileURL(join(base, "test/helpers/peer.mjs")));
const { default: plugin } = await import(pathToFileURL(join(base, "lib/index.mjs")));
const dir = await mkdtemp(join(tmpdir(), "whaleness-push-"));
const deviceFile = join(dir, "test-devices.json");
const registry = createRegistry(deviceFile);
const paired = registry.claimPairing(registry.createPairing("sandbox").code);

const messages = [],
	posts = [];
const previous = globalThis.fetch;
globalThis.fetch = async (url, init) => {
	assert.equal(url, "https://push-dev.whaleness.cc/v2/push");
	posts.push({ body: JSON.parse(init.body), init });
	return new Response(null, { status: 204 });
};
const server = createServer();
const listeners = {};
let dispose, socket;
try {
	server.listen(0, "127.0.0.1");
	await once(server, "listening");
	const port = server.address().port;
	dispose = attach({ plugin, createTestConnection, deviceFile, server, port, listeners });
	socket = new WebSocket("ws://127.0.0.1:" + port + "/ws/mobile", {
		headers: { Authorization: "Bearer " + paired.token, "X-DSH-Channel": "control" },
	});
	socket.on("message", (bytes) => messages.push(JSON.parse(bytes.toString())));
	await waitFor(() => messages.some((frame) => frame.kind === "hello"));
	const hello = messages.find((frame) => frame.kind === "hello");
	assert.ok(hello.authenticated);
	const offer = hello.capabilities.find((c) => c.startsWith("apns-jwe-v2."));
	const [, device, nonce, der, x, signature] = offer.split(".");

	const pub = Buffer.from(x, "base64url");
	assert.ok(hello.capabilities.includes("apns-sealed-v2." + digest(pub) + "." + device));
	const signingKey = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" });
	assert.ok(
		verify(
			null,
			Buffer.from(offer.slice(0, offer.lastIndexOf("."))),
			signingKey,
			Buffer.from(signature, "base64url"),
		),
	);
	const key = Buffer.from(der, "base64url");
	const header = Buffer.from(
		JSON.stringify({ alg: "RSA-OAEP-256", enc: "A256GCM", kid: digest(key), nonce, seq: 1 }),
	).toString("base64url");
	const cek = randomBytes(32),
		iv = randomBytes(12);
	const wrapped = publicEncrypt(
		{ key: createPublicKey({ key, format: "der", type: "pkcs1" }), oaepHash: "sha256" },
		cek,
	);
	const cipher = createCipheriv("aes-256-gcm", cek, iv);
	cipher.setAAD(Buffer.from(header));
	const recipient = generateKeyPairSync("rsa", { modulusLength: 3072 });
	const register = {
		previewKey: recipient.publicKey.export({ type: "pkcs1", format: "der" }).toString("base64url"),
		type: "push-register",
		profileId: "phone",
		scope: "all",
		apnsEnvironment: "sandbox",
		subscription: "aa".repeat(32) + "." + "bb".repeat(32),
	};
	const body = Buffer.concat([cipher.update(JSON.stringify(register)), cipher.final()]);
	const jwe = [
		header,
		...[wrapped, iv, body, cipher.getAuthTag()].map((b) => b.toString("base64url")),
	].join(".");
	const send = (msg) => socket.send(JSON.stringify(msg));
	send(register);
	send({ type: "push-jwe", jwe });
	send({ type: "push-jwe", jwe });
	send({ type: "ping", requestId: "ready" });
	await waitFor(() => messages.some((m) => m.kind === "pong"));
	assert.deepEqual(
		messages.flatMap((m) => (m.code === "push-disabled" ? [m.requestType] : [])),
		["push-register", "push-jwe"],
	);
	socket.close();
	await once(socket, "close");
	dispose();
	dispose = attach({ plugin, createTestConnection, deviceFile, server, port, listeners });
	listeners["session/event"](
		{ id: "from-web" },
		{ type: "turn/end", seq: 1, time: Date.now(), data: { turn: 2, reason: { kind: "stop" } } },
	);
	await waitFor(() => posts.length);
	assert.equal(posts.length, 1);
	const post = posts[0];
	assert.equal(post.body.event, "completed");
	assert.equal(post.body.source, undefined);
	assert.doesNotMatch(post.init.body, /小鲸|退出 App|private reply|test-bot|previewKey/);
	const other = generateKeyPairSync("rsa", { modulusLength: 3072 });
	function openPreview(post) {
		const parts = post.body.preview.split(".");
		assert.equal(parts.length, 6);
		const [previewHeader, wrappedKey, nonceBytes, ciphertext, tag, sig] = parts.map((value) =>
			Buffer.from(value, "base64url"),
		);
		const route = [register.profileId, post.body.sessionId, post.body.eventId]
			.map((value) => Buffer.from(value).toString("base64url"))
			.join(".");
		const signed = "whaleness-preview-v1." + route + "." + parts.slice(0, 5).join(".");
		assert.ok(verify(null, Buffer.from(signed), signingKey, sig));
		assert.ok(!verify(null, Buffer.from(signed.replace(route, "wrong-route")), signingKey, sig));
		assert.throws(() => privateDecrypt({ key: other.privateKey, oaepHash: "sha256" }, wrappedKey));
		const secret = privateDecrypt({ key: recipient.privateKey, oaepHash: "sha256" }, wrappedKey);
		const dc = createDecipheriv("aes-256-gcm", secret, nonceBytes);
		dc.setAAD(Buffer.from(previewHeader.toString("base64url")));
		dc.setAuthTag(tag);
		return JSON.parse(Buffer.concat([dc.update(ciphertext), dc.final()]).toString());
	}
	const content = openPreview(post);
	assert.deepEqual(content, {
		name: "小鲸",
		chatId: "test-bot",
		prompt: "为什么退出 App 后收不到推送？",
		detail: "private reply",
		event: "completed",
	});
	assert.equal(post.body.device, device);
	assert.equal(post.body.subscription, register.subscription);
	assert.equal(post.body.deviceToken, undefined);
	assert.equal(post.init.headers["x-push-key"], pub.toString("hex"));
	assert.ok(
		verify(
			null,
			Buffer.from(post.init.body),
			signingKey,
			Buffer.from(post.init.headers["x-push-signature"], "hex"),
		),
	);
	const abort = new AbortController();
	void listeners["approval/request"](
		{
			agent: { id: "approval" },
			toolName: "Bash",
			signal: abort.signal,
			displayReason: { "zh-CN": "允许写入配置？", en: "Write config?" },
			arguments: { command: "private command" },
		},
		() => new Promise(() => {}),
	).catch(() => {});
	listeners["session/event"](
		{ id: "failure" },
		{
			type: "turn/end",
			seq: 2,
			time: Date.now(),
			data: { turn: 3, error: { message: "连接超时\nprivate stack" } },
		},
	);
	await waitFor(() => posts.length === 3);
	abort.abort();
	for (const [event, detail] of [
		["approval", "允许写入配置？"],
		["failed", "连接超时"],
	]) {
		const delivery = posts.find((row) => row.body.event === event);
		assert.doesNotMatch(delivery.init.body, /允许写入|连接超时|private command|private stack/);
		assert.deepEqual(openPreview(delivery), { name: "移动端开发", event, detail });
	}
	process.stdout.write(
		"Encrypted registration, replay rejection, restart, Web, approval and failure push passed\n",
	);
} finally {
	socket?.terminate();
	dispose?.();
	server.close();
	globalThis.fetch = previous;
	await rm(dir, { recursive: true, force: true });
}
