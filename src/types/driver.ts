export interface ToolCall {
  name: string;
  arguments?: Record<string, unknown>;
}

export interface AgentDispatchResult {
  text: string;
  toolCalls: ToolCall[];
  raw?: unknown;
}

export interface AgentDriverInitOptions {
  endpoint?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  /** Opt-in: allow literal private/loopback endpoint host (local testing). */
  allowPrivateTargets?: boolean | undefined;
  /** Exact hosts allowed even if private/metadata/internal. */
  allowedPrivateHosts?: string[] | undefined;
}

export interface AgentDriver {
  readonly id: string;
  init(options: AgentDriverInitOptions): Promise<void>;
  dispatch(prompt: string): Promise<AgentDispatchResult>;
  teardown(): Promise<void>;
}
