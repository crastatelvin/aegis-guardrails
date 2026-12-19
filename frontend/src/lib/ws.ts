import { useEffect, useSyncExternalStore } from "react";
import { getStoredKey, wsUrl } from "./api";

export interface LiveEvent {
  id: string;
  audit_id: string;
  request_id: string;
  ts: string | null;
  rail: string;
  action: string;
  severity: string;
  risk_score: number;
  categories: string[];
  reason: string;
  policy_version?: string | null;
  provider?: string | null;
  model?: string | null;
  latency_ms?: Record<string, unknown>;
  input_preview?: string | null;
}

type EventListener = (event: LiveEvent) => void;
type StatusListener = (connected: boolean) => void;

class LiveSocket {
  private ws: WebSocket | null = null;
  private startedKey: string | null = null;
  private reconnectTimer: number | null = null;
  private stopped = false;
  private eventListeners = new Set<EventListener>();
  private statusListeners = new Set<StatusListener>();
  private status = false;

  connect(): void {
    const key = getStoredKey();
    if (!key) return;
    if (this.startedKey === key && this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) return;
    this.disconnect();
    this.startedKey = key;
    this.stopped = false;
    this.open(key);
  }

  private open(key: string): void {
    try {
      const ws = new WebSocket(wsUrl(key));
      this.ws = ws;
      ws.onopen = () => this.setStatus(true);
      ws.onclose = () => {
        this.setStatus(false);
        if (!this.stopped && getStoredKey() === key) {
          this.reconnectTimer = window.setTimeout(() => this.open(key), 2000);
        }
      };
      ws.onerror = () => this.setStatus(false);
      ws.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data);
          if (payload.event === "decision" && payload.data) {
            this.eventListeners.forEach((listener) => listener(payload.data as LiveEvent));
          }
        } catch {
          /* ignore malformed messages */
        }
      };
    } catch {
      this.setStatus(false);
    }
  }

  disconnect(): void {
    this.stopped = true;
    if (this.reconnectTimer) window.clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        /* ignore */
      }
      this.ws = null;
    }
    this.startedKey = null;
    this.setStatus(false);
  }

  private setStatus(next: boolean): void {
    if (this.status === next) return;
    this.status = next;
    this.statusListeners.forEach((listener) => listener(next));
  }

  subscribeEvents(listener: EventListener): () => void {
    this.eventListeners.add(listener);
    return () => this.eventListeners.delete(listener);
  }

  subscribeStatus(listener: StatusListener): () => void {
    this.statusListeners.add(listener);
    return () => this.statusListeners.delete(listener);
  }

  getStatus(): boolean {
    return this.status;
  }
}

export const liveSocket = new LiveSocket();

export function useLiveStatus(): boolean {
  return useSyncExternalStore(
    (cb) => liveSocket.subscribeStatus(cb),
    () => liveSocket.getStatus(),
    () => false,
  );
}

export function useLiveEvents(handler: (event: LiveEvent) => void): void {
  useEffect(() => liveSocket.subscribeEvents(handler), [handler]);
}
