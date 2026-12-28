import express, { type Request, type Response } from "express";
import { randomUUID } from "node:crypto";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import { getOAuthProtectedResourceMetadataUrl, mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { AUTHORIZATION_CONFIRM_PATH, SingleUserOAuthProvider } from "./mcpAuth/SingleUserOAuthProvider.ts";

const MCP_PATH = "/mcp";
const HEALTH_PATH = "/health";
// Clients rarely send DELETE, and every session holds its own McpServer (about 3 MB), so unused sessions must be closed.
const DEFAULT_SESSION_IDLE_TIMEOUT_MS = 30 * 60 * 1000;
const DEFAULT_MAX_SESSIONS = 20;
const MAX_SESSION_SWEEP_INTERVAL_MS = 60 * 1000;

const authorizationConfirmationSchema = z.object({
	request: z.string().min(1),
	password: z.string().min(1),
});

interface McpHttpLogger {
	info(bindings: Record<string, unknown>, message: string): void;
	warn(bindings: Record<string, unknown>, message: string): void;
	error(bindings: Record<string, unknown>, message: string): void;
}

interface ActiveSession {
	readonly server: McpServer;
	readonly transport: StreamableHTTPServerTransport;
	lastUsedAt: number;
	/** POST requests still being answered. Standalone GET streams do not count, because clients may abandon them. */
	pendingRequests: number;
}

export interface McpHttpOAuthOptions {
	readonly provider: SingleUserOAuthProvider;
	/** Public origin of this server as clients reach it, for example `https://example.onrender.com`. */
	readonly publicUrl: URL;
}

export interface McpHttpServerOptions {
	readonly createServer: () => McpServer;
	readonly logger?: McpHttpLogger;
	/** When set, every `/mcp` request must carry an access token issued by this provider. */
	readonly oauth?: McpHttpOAuthOptions;
	/** Time without requests after which a session is closed. Defaults to 30 minutes. */
	readonly sessionIdleTimeoutMs?: number;
	/** Number of sessions above which the least recently used ones are closed. Defaults to 20. */
	readonly maxSessions?: number;
}

const silentLogger: McpHttpLogger = {
	info: () => undefined,
	warn: () => undefined,
	error: () => undefined,
};

export class McpHttpServer {
	public readonly app = express();

	private readonly createServer: () => McpServer;
	private readonly logger: McpHttpLogger;
	private readonly sessions = new Map<string, ActiveSession>();
	private readonly sessionIdleTimeoutMs: number;
	private readonly maxSessions: number;
	private readonly sessionSweepTimer: NodeJS.Timeout;

	public constructor(options: McpHttpServerOptions) {
		this.createServer = options.createServer;
		this.logger = options.logger ?? silentLogger;
		this.sessionIdleTimeoutMs = options.sessionIdleTimeoutMs ?? DEFAULT_SESSION_IDLE_TIMEOUT_MS;
		this.maxSessions = options.maxSessions ?? DEFAULT_MAX_SESSIONS;
		this.sessionSweepTimer = setInterval(
			() => this.closeIdleSessions(),
			Math.min(this.sessionIdleTimeoutMs, MAX_SESSION_SWEEP_INTERVAL_MS),
		);
		// The sweep alone must not keep the process running.
		this.sessionSweepTimer.unref();
		this.app.use(express.json());
		// Liveness probe for hosting platforms; it stays public and reveals no account or session data.
		this.app.get(HEALTH_PATH, (_request, response) => {
			response.status(200).json({ status: "ok" });
		});
		if (options.oauth) {
			this.enableOAuth(options.oauth);
		}
		this.app.post(MCP_PATH, (request, response) => this.handlePost(request, response));
		this.app.get(MCP_PATH, (request, response) => this.handleExistingSession(request, response));
		this.app.delete(MCP_PATH, (request, response) => this.handleExistingSession(request, response));
	}

	public get activeSessionCount(): number {
		return this.sessions.size;
	}

	public async closeSessions(): Promise<void> {
		clearInterval(this.sessionSweepTimer);
		const sessions = [...this.sessions.values()];
		await Promise.allSettled(sessions.map(({ server }) => server.close()));
		this.sessions.clear();
		this.logger.info({ sessionCount: sessions.length }, "MCP sessions closed");
	}

	private enableOAuth(oauth: McpHttpOAuthOptions): void {
		const resourceServerUrl = new URL(MCP_PATH, oauth.publicUrl);

		// The server is expected to sit behind the hosting platform's reverse proxy.
		this.app.set("trust proxy", 1);
		this.app.use(
			mcpAuthRouter({
				provider: oauth.provider,
				issuerUrl: oauth.publicUrl,
				resourceServerUrl,
				resourceName: "Fitatu MCP",
				// Client secrets are derived from the client id and stay valid until the password changes.
				clientRegistrationOptions: { clientSecretExpirySeconds: 0 },
			}),
		);
		this.app.post(
			AUTHORIZATION_CONFIRM_PATH,
			express.urlencoded({ extended: false }),
			async (request, response) => {
				const confirmation = authorizationConfirmationSchema.safeParse(request.body);
				if (!confirmation.success) {
					response.status(400).type("text/plain").send("Invalid authorization form.");
					return;
				}
				try {
					await oauth.provider.confirmAuthorization(
						confirmation.data.request,
						confirmation.data.password,
						response,
					);
				} catch (error) {
					this.handleFailure(response, error);
				}
			},
		);
		this.app.use(
			MCP_PATH,
			requireBearerAuth({
				verifier: oauth.provider,
				resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(resourceServerUrl),
			}),
		);
	}

	private async handlePost(request: Request, response: Response): Promise<void> {
		const sessionId = getSessionId(request);
		if (sessionId) {
			await this.handleExistingSession(request, response);
			return;
		}

		if (!isInitializeRequest(request.body)) {
			this.logger.warn({}, "MCP request rejected because no session id was provided");
			writeJsonRpcError(response, 400, -32000, "Mcp-Session-Id header is required");
			return;
		}

		await this.initializeSession(request, response);
	}

	private async initializeSession(request: Request, response: Response): Promise<void> {
		let activeSession: ActiveSession;
		const transport = new StreamableHTTPServerTransport({
			sessionIdGenerator: () => randomUUID(),
			onsessioninitialized: (sessionId) => {
				this.sessions.set(sessionId, activeSession);
				this.logger.info({ sessionId }, "MCP session initialized");
				this.closeExcessSessions();
			},
		});
		const server = this.createServer();
		activeSession = { server, transport, lastUsedAt: Date.now(), pendingRequests: 0 };
		trackRequest(activeSession, request, response);

		transport.onclose = () => {
			const sessionId = transport.sessionId;
			if (sessionId && this.sessions.delete(sessionId)) {
				this.logger.info({ sessionId }, "MCP session closed");
			}
		};

		try {
			await server.connect(transport);
			await transport.handleRequest(request, response, request.body);
		} catch (error) {
			await server.close().catch(() => undefined);
			this.handleFailure(response, error);
		}
	}

	private async handleExistingSession(request: Request, response: Response): Promise<void> {
		const sessionId = getSessionId(request);
		if (!sessionId) {
			this.logger.warn({}, "MCP request rejected because no session id was provided");
			writeJsonRpcError(response, 400, -32000, "Mcp-Session-Id header is required");
			return;
		}

		const session = this.sessions.get(sessionId);
		if (!session) {
			this.logger.warn({ sessionId }, "MCP request rejected for an unknown session");
			writeJsonRpcError(response, 404, -32001, "Session not found");
			return;
		}

		trackRequest(session, request, response);
		try {
			await session.transport.handleRequest(request, response, request.body);
		} catch (error) {
			this.handleFailure(response, error);
		}
	}

	private closeIdleSessions(): void {
		const idleSince = Date.now() - this.sessionIdleTimeoutMs;
		for (const [sessionId, session] of this.sessions) {
			if (session.pendingRequests === 0 && session.lastUsedAt <= idleSince) {
				this.evictSession(sessionId, session, "idle");
			}
		}
	}

	private closeExcessSessions(): void {
		const excessCount = this.sessions.size - this.maxSessions;
		if (excessCount <= 0) {
			return;
		}
		// Sessions that are still answering a request stay open, even if the limit is exceeded for a moment.
		const leastRecentlyUsed = [...this.sessions]
			.filter(([, session]) => session.pendingRequests === 0)
			.sort(([, first], [, second]) => first.lastUsedAt - second.lastUsedAt)
			.slice(0, excessCount);
		for (const [sessionId, session] of leastRecentlyUsed) {
			this.evictSession(sessionId, session, "session limit");
		}
	}

	/** Later requests with this session id get 404, which tells the client to initialize a new session. */
	private evictSession(sessionId: string, session: ActiveSession, reason: string): void {
		this.sessions.delete(sessionId);
		this.logger.info({ sessionId, reason, sessionCount: this.sessions.size }, "MCP session evicted");
		void session.server.close().catch((error: unknown) => {
			this.logger.error(
				{ sessionId, errorName: error instanceof Error ? error.name : "UnknownError" },
				"Closing an evicted MCP session failed",
			);
		});
	}

	private handleFailure(response: Response, error: unknown): void {
		this.logger.error(
			{ errorName: error instanceof Error ? error.name : "UnknownError" },
			"Error handling MCP request",
		);
		if (!response.headersSent) {
			writeJsonRpcError(response, 500, -32603, "Internal server error");
		}
	}
}

function trackRequest(session: ActiveSession, request: Request, response: Response): void {
	session.lastUsedAt = Date.now();
	if (request.method !== "POST") {
		return;
	}
	session.pendingRequests += 1;
	response.once("close", () => {
		session.pendingRequests -= 1;
		session.lastUsedAt = Date.now();
	});
}

function getSessionId(request: Request): string | undefined {
	const value = request.headers["mcp-session-id"];
	return typeof value === "string" && value ? value : undefined;
}

function writeJsonRpcError(response: Response, status: number, code: number, message: string): void {
	response.status(status).json({
		jsonrpc: "2.0",
		error: { code, message },
		id: null,
	});
}
