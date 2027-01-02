import { setTimeout as sleep } from "node:timers/promises";
export function attach({
	plugin,
	createTestConnection,
	deviceFile,
	server,
	port,
	listeners,
	lanHost,
	activitySession,
	disconnected,
}) {
	let dispose;
	plugin.apply(
		{
			webServer: {
				port,
				register(route) {
					server.on("request", route.handler);
					return () => server.off("request", route.handler);
				},
				registerUpgrade(route) {
					server.on("upgrade", route.handler);
					return () => server.off("upgrade", route.handler);
				},
			},
			connection: {
				...createTestConnection(),
				createSharedFetchHandler() {
					return {
						requestBodyMode: () => "buffered",
						async fetch(request) {
							if (
								request.url !== "http://localhost/api/bot" ||
								(await request.json()).endpoint !== "state"
							) {
								return new Response(null, { status: 404 });
							}
							return Response.json({
								ok: true,
								value: {
									bots: [
										{
											id: "test-bot",
											name: "小鲸",
											avatar: {
												image:
													"data:image/svg+xml;base64," +
													Buffer.from(
														'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80"><circle fill="#2266dd" cx="40" cy="40" r="40"/><path fill="white" d="M10 40Q27 10 52 38L70 26V54L52 42Q25 70 10 40Z"/><circle fill="#2266dd" cx="25" cy="38" r="4"/></svg>',
													).toString("base64"),
											},
											preview: "private reply",
											sessionId: activitySession ? activitySession() + "-web" : "from-web",
										},
									],
									rooms: [],
								},
							});
						},
					};
				},
			},
			typertGateway: {
				async invoke(request) {
					if (request.namespace === "session" && request.method === "projections") {
						return {
							kind: "sequenced",
							asOfSeq: 41,
							values: {
								title: "移动端开发",
								turnOutline: [
									{
										turn: 2,
										seq: 40,
										prompt: "为什么退出 App 后收不到推送？",
										response: "private reply",
									},
								],
							},
						};
					}
					return { items: [] };
				},
				async stream(request) {
					return (async function* () {
						if (activitySession && request.namespace === "session" && request.method === "follow") {
							yield {
								type: "snapshot",
								header: { version: 4, id: activitySession() },
								cursor: 41,
								records: [],
								hasMore: false,
								projections: { asOfSeq: 41, values: {} },
								assistantStream: { revision: 0 },
							};
							while (!request.signal.aborted && !disconnected()) {
								await sleep(20);
							}
							if (request.signal.aborted) {
								return;
							}
							yield {
								type: "assistant-stream",
								frame: {
									type: "start",
									attemptId: "a1",
									revision: 1,
									startedAfterSeq: 41,
									turn: 2,
									step: 3,
								},
							};
							yield {
								type: "assistant-stream",
								frame: {
									type: "chunk",
									attemptId: "a1",
									revision: 2,
									index: 0,
									time: Date.now(),
									chunk: { type: "text-delta", index: 0, text: "hello" },
								},
							};
							while (!request.signal.aborted) {
								await sleep(20);
							}
							return;
						}
						yield {
							type: "baseline",
							value:
								request.namespace === "workspace"
									? { items: [], archivedSessionIds: [] }
									: { projections: {} },
						};
						while (!request.signal.aborted) {
							await sleep(10);
						}
					})();
				},
			},
			agentDefaultModel: { currentSelection: () => ({ provider: "test", model: "fixture" }) },
			on(name, handler) {
				listeners[name] = handler;
				return () => {};
			},
			effect(factory) {
				dispose = factory();
			},
		},
		{
			deviceFile,
			requireAuth: true,
			gatewayEnabled: true,
			...(lanHost ? { lanEnabled: true, lanHost, lanPort: 0 } : null),
		},
	);
	return dispose;
}
