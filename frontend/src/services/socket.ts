import type { TaskLogMessageRaw } from "../types/contracts";

export interface TaskSocketCallbacks {
  onOpen?: () => void;
  onClose?: (event: CloseEvent) => void;
  onMessage: (message: TaskLogMessageRaw) => void;
  onStateChange?: (state: "CONNECTING" | "CONNECTED" | "RECONNECTING" | "FAILED") => void;
  onRetry?: (attempt: number, delayMs: number, reason: string) => void;
  onError?: (error: string) => void;
  onGiveUp?: (reason: string) => void;
}

export interface TaskSocketOptions {
  maxRetries?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
}

export interface TaskLogSocketController {
  connect: () => void;
  close: () => void;
}

function closeCodeReason(code: number): string {
  switch (code) {
    case 1000:
      return "连接正常关闭";
    case 1001:
      return "连接已离开页面上下文";
    case 1005:
      return "连接关闭（无状态码）";
    case 1006:
      return "连接异常断开（网络中断或握手失败）";
    case 1008:
      return "请求参数无效或任务不存在";
    case 1011:
      return "服务端内部错误";
    default:
      return `连接关闭（code=${code}）`;
  }
}

function buildSocketUrl(taskId: string): string {
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${protocol}//${window.location.host}/api/logs?task_id=${encodeURIComponent(taskId)}`;
}

function parseSocketMessage(payload: unknown): TaskLogMessageRaw | null {
  if (!payload || typeof payload !== "object") return null;
  const candidate = payload as Partial<TaskLogMessageRaw>;
  if (!candidate.type || typeof candidate.type !== "string") return null;
  return candidate as TaskLogMessageRaw;
}

export function createTaskLogSocket(
  taskId: string,
  callbacks: TaskSocketCallbacks,
  options: TaskSocketOptions = {},
): TaskLogSocketController {
  const maxRetries = options.maxRetries ?? 5;
  const baseDelayMs = options.baseDelayMs ?? 900;
  const maxDelayMs = options.maxDelayMs ?? 6500;

  let socket: WebSocket | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let retries = 0;
  let manualClose = false;
  let lastErrorReason = "";

  const connect = () => {
    if (manualClose) return;

    callbacks.onStateChange?.(retries === 0 ? "CONNECTING" : "RECONNECTING");

    socket = new WebSocket(buildSocketUrl(taskId));

    socket.onopen = () => {
      retries = 0;
      callbacks.onStateChange?.("CONNECTED");
      callbacks.onOpen?.();
    };

    socket.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        const parsed = parseSocketMessage(data);
        if (parsed) {
          callbacks.onMessage(parsed);
        }
      } catch {
        callbacks.onError?.("WebSocket 消息解析失败");
      }
    };

    socket.onerror = () => {
      lastErrorReason = "WebSocket 连接异常（网络或代理异常）";
      callbacks.onError?.(lastErrorReason);
    };

    socket.onclose = (event) => {
      callbacks.onClose?.(event);
      if (manualClose) return;

      const reasonFromEvent = event.reason?.trim();
      const reason = [closeCodeReason(event.code), reasonFromEvent, lastErrorReason].filter(Boolean).join("；");

      // 1000: 正常关闭（常见于后端任务结束）；1008: 参数/任务错误，重连无意义。
      if (event.code === 1000) {
        return;
      }
      if (event.code === 1008) {
        callbacks.onError?.(reason);
        callbacks.onStateChange?.("FAILED");
        callbacks.onGiveUp?.(reason);
        return;
      }

      if (retries >= maxRetries) {
        callbacks.onError?.(reason);
        callbacks.onStateChange?.("FAILED");
        callbacks.onGiveUp?.(reason);
        return;
      }

      retries += 1;
      const delay = Math.min(baseDelayMs * 2 ** (retries - 1), maxDelayMs);
      callbacks.onRetry?.(retries, delay, reason);
      reconnectTimer = setTimeout(connect, delay);
    };
  };

  const close = () => {
    manualClose = true;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (socket && socket.readyState <= WebSocket.OPEN) {
      socket.close();
    }
    socket = null;
  };

  return {
    connect,
    close,
  };
}
