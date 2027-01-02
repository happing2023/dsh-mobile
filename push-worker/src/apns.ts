const encoder = new TextEncoder();
// The provider constructs every label. No model text, command, path or tool arguments.
export const stages = {
	preparing: ["preparing", "正在分析执行步骤"],
	context: ["context", "正在准备上下文"],
	reasoning: ["reasoning", "正在思考"],
	message: ["message", "正在生成回复"],
	reading: ["reading", "正在读取文件"],
	editing: ["editing", "正在编辑文件"],
	command: ["command", "正在执行命令"],
	searching: ["searching", "正在搜索"],
	tool: ["tool", "正在调用工具"],
	result: ["result", "工具执行完成"],
	retry: ["preparing", "正在重试"],
	resumed: ["preparing", "继续执行"],
} as const;
export type Progress = { kind: keyof typeof stages; step?: number; characters?: number };
function progressState(p: Progress) {
	const [stepKind, detail] = stages[p.kind];
	const parts = [];
	if (p.step !== undefined) {
		parts.push("第 " + p.step + " 步");
	}
	if (p.characters !== undefined) {
		parts.push("已生成 " + p.characters + " 字");
	}
	return { stepKind, detail, secondaryDetail: parts.join(" · ") || undefined };
}
export const messages = {
	progress: ["running", "正在执行"],
	test: ["test", "APNs 测试通知"],
	approval: ["awaitingApproval", "需要审批"],
	question: ["awaitingChoice", "需要回答"],
	completed: ["completed", "执行完成"],
	failed: ["failed", "执行失败"],
} as const;

type EventName = keyof typeof messages;
export type Notice = {
	gatewayId: string;
	sessionId: string;
	profileId: string;
	eventId: string;
	timestamp: number;
	event: EventName;
	progress?: Progress;
	preview?: string;
	deviceToken: string;
	activityToken?: string;
};

export type Provider = {
	APNS_TEAM_ID: string;
	APNS_KEY_ID: string;
	APNS_PRIVATE_KEY: string;
	APNS_BUNDLE_ID: string;
};
function base64url(data: Uint8Array) {
	return btoa(String.fromCharCode(...data))
		.replaceAll("+", "-")
		.replaceAll("/", "_")
		.replace(/=+$/, "");
}

// Cache only the provider credential in this isolate. Never cache requests or device tokens.
let provider: { team: string; kid: string; issued: number; jwt: string } | undefined;
export async function credential(env: Provider, now: number) {
	const team = env.APNS_TEAM_ID;
	const kid = env.APNS_KEY_ID;
	if (
		provider &&
		provider.team === team &&
		provider.kid === kid &&
		now >= provider.issued &&
		now - provider.issued < 3000
	) {
		return provider.jwt;
	}
	const pem = env.APNS_PRIVATE_KEY.replaceAll(/-----\w+ PRIVATE KEY-----|\s/g, "");
	const key = await crypto.subtle.importKey(
		"pkcs8",
		Uint8Array.from(atob(pem), (c) => c.charCodeAt(0)),
		{ name: "ECDSA", namedCurve: "P-256" },
		false,
		["sign"],
	);
	const header = base64url(encoder.encode(JSON.stringify({ alg: "ES256", kid })));
	const claims = base64url(encoder.encode(JSON.stringify({ iss: team, iat: now })));
	const input = header + "." + claims;
	const signature = await crypto.subtle.sign(
		{ name: "ECDSA", hash: "SHA-256" },
		key,
		encoder.encode(input),
	);
	const jwt = input + "." + base64url(new Uint8Array(signature));
	provider = { team, kid, issued: now, jwt };
	return jwt;
}

export async function submit(
	n: Notice,
	jwt: string,
	bundle: string,
	activity: boolean,
	post: typeof fetch,
	environment: "sandbox" | "production" = "sandbox",
) {
	const [phase, title] = messages[n.event];
	const progress = n.event === "progress";
	if (progress && (!activity || !n.progress || !n.activityToken)) {
		throw Error("Missing activity target");
	}
	const end = n.event === "completed" || n.event === "failed";
	const type = activity ? "liveactivity" : "alert";
	const topic = activity ? bundle + ".push-type.liveactivity" : bundle;
	const target = activity ? n.activityToken : n.deviceToken;
	const collapse = await crypto.subtle.digest(
		"SHA-256",
		encoder.encode(
			JSON.stringify([n.gatewayId, n.sessionId, progress ? "progress" : n.eventId, type]),
		),
	);
	const payload = activity
		? {
				aps: {
					timestamp: n.timestamp,
					event: end ? "end" : "update",
					"content-state": {
						phase,
						status: title,
						...(progress && n.progress ? progressState(n.progress) : null),
						updatedAt: n.timestamp - 978_307_200,
					},
					...(end ? { "dismissal-date": n.timestamp + 30 } : { "stale-date": n.timestamp + 90 }),
				},
			}
		: n.event === "test"
			? {
					pushTestID: n.eventId,
					aps: {
						alert: { title, body: "这台设备已收到来自 Whaleness 的远程推送。" },
						sound: "default",
					},
				}
			: {
					gatewayID: n.profileId,
					sessionID: n.sessionId,
					eventID: n.eventId,
					...(n.preview ? { preview: n.preview } : null),
					aps: {
						alert: { title, body: "打开 App 查看详情" },
						sound: "default",
						...(n.preview ? { "mutable-content": 1 } : null),
					},
				};
	let body = JSON.stringify(payload);
	// A long route can leave less room than usual. Never split an authenticated envelope.
	if (encoder.encode(body).length > 4096 && n.preview && !activity) {
		body = JSON.stringify({
			gatewayID: n.profileId,
			sessionID: n.sessionId,
			eventID: n.eventId,
			aps: { alert: { title, body: "打开 App 查看详情" }, sound: "default" },
		});
	}
	const origin =
		environment === "production"
			? "https://api.push.apple.com"
			: "https://api.sandbox.push.apple.com";
	const response = await post(origin + "/3/device/" + target, {
		method: "POST",
		redirect: "error",
		signal: AbortSignal.timeout(6000),
		headers: {
			"content-type": "application/json",
			authorization: "bearer " + jwt,
			"apns-topic": topic,
			"apns-push-type": type,
			"apns-priority": progress ? "5" : "10",
			"apns-expiration": String(
				n.timestamp + (progress ? 20 : n.event === "test" ? 45 : activity ? 90 : 300),
			),
			"apns-collapse-id": base64url(new Uint8Array(collapse)),
		},
		body,
	});
	await response.body?.cancel();
	return response.status;
}
