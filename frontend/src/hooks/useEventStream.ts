import { useEffect, useRef, useState } from 'react';

export type StreamMode = 'streaming' | 'reconnecting' | 'polling';

const MAX_SEEN_IDS = 200;

export function useEventStream(
  enabled: boolean,
  onEvent: (payload: any) => void,
): { connected: boolean; streamMode: StreamMode } {
  const [streamMode, setStreamMode] = useState<StreamMode>(() =>
    enabled && typeof EventSource !== 'undefined' ? 'reconnecting' : 'polling',
  );
  const cbRef = useRef(onEvent);
  cbRef.current = onEvent;
  const seenIdsRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    if (!enabled || typeof EventSource === 'undefined') {
      setStreamMode('polling');
      return;
    }
    let active = true;
    let es: EventSource | null = null;
    let retryTimer: number | null = null;
    let everConnected = false;
    let retryAttempt = 0;

    const connect = () => {
      if (!active) return;
      es = new EventSource('/api/events/stream', { withCredentials: true });
      es.onopen = () => {
        if (!active) return;
        everConnected = true;
        retryAttempt = 0;
        setStreamMode('streaming');
      };
      es.onmessage = (ev) => {
        if (!active) return;
        setStreamMode('streaming');
        try {
          const parsed = JSON.parse(ev.data);
          const evId = parsed?.event_id ? String(parsed.event_id) : '';
          if (evId) {
            if (seenIdsRef.current.has(evId)) {
              return;
            }
            if (seenIdsRef.current.size >= MAX_SEEN_IDS) {
              const first = seenIdsRef.current.values().next().value;
              if (first) seenIdsRef.current.delete(first);
            }
            seenIdsRef.current.add(evId);
          }
          cbRef.current(parsed);
        } catch {
          // ignore malformed SSE frame
        }
      };
      es.onerror = () => {
        setStreamMode(everConnected ? 'reconnecting' : 'polling');
        es?.close();
        if (active) {
          const delayMs = Math.min(30000, 1500 * 2 ** Math.min(retryAttempt, 5));
          retryAttempt += 1;
          retryTimer = window.setTimeout(connect, delayMs);
        }
      };
    };

    connect();
    return () => {
      active = false;
      setStreamMode('polling');
      es?.close();
      if (retryTimer !== null) window.clearTimeout(retryTimer);
    };
  }, [enabled]);

  return { connected: streamMode === 'streaming', streamMode };
}
