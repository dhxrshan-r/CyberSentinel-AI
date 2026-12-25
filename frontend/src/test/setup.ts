import '@testing-library/jest-dom/vitest';
import { beforeEach, afterEach } from 'vitest';

class MemoryStorage implements Storage {
  private store = new Map<string, string>();

  get length(): number {
    return this.store.size;
  }

  clear(): void {
    this.store.clear();
  }

  getItem(key: string): string | null {
    return this.store.has(key) ? this.store.get(key)! : null;
  }

  key(index: number): string | null {
    const keys = Array.from(this.store.keys());
    return index >= 0 && index < keys.length ? keys[index] : null;
  }

  removeItem(key: string): void {
    this.store.delete(key);
  }

  setItem(key: string, value: string): void {
    this.store.set(String(key), String(value));
  }
}

function ensureStorage(name: 'localStorage' | 'sessionStorage') {
  let valid = false;
  try {
    const existing = (globalThis as any)[name];
    if (existing && typeof existing.getItem === 'function' && typeof existing.clear === 'function') {
      valid = true;
    }
  } catch {
    valid = false;
  }
  if (!valid) {
    const mem = new MemoryStorage();
    Object.defineProperty(globalThis, name, { configurable: true, writable: true, value: mem });
    if (typeof window !== 'undefined') {
      Object.defineProperty(window, name, { configurable: true, writable: true, value: mem });
    }
  }
}

ensureStorage('localStorage');
ensureStorage('sessionStorage');

beforeEach(() => {
  ensureStorage('localStorage');
  ensureStorage('sessionStorage');
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  try {
    localStorage.clear();
    sessionStorage.clear();
  } catch {
    // ignore cleanup edge cases
  }
});

class ResizeObserverMock {
  observe() {}
  unobserve() {}
  disconnect() {}
}

class EventSourceMock {
  onopen: ((ev: any) => void) | null = null;
  onmessage: ((ev: any) => void) | null = null;
  onerror: ((ev: any) => void) | null = null;
  url: string;
  constructor(url: string) {
    this.url = url;
  }
  close() {}
}

(globalThis as any).ResizeObserver = ResizeObserverMock;
(globalThis as any).EventSource = EventSourceMock;

if (!window.matchMedia) {
  (window as any).matchMedia = () => ({
    matches: false,
    media: '',
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  });
}

if (!URL.createObjectURL) {
  (URL as any).createObjectURL = () => 'blob:mock-url';
}
if (!URL.revokeObjectURL) {
  (URL as any).revokeObjectURL = () => {};
}
