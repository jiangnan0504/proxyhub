/** 管理员登录状态。
 *
 * 令牌只保存在 sessionStorage：关闭标签页后需要重新登录，
 * 避免在共享机器上留下长期有效的凭据。
 */

import { computed, reactive } from "vue";

const STORAGE_KEY = "proxyhub.adminToken";

interface SessionState {
  token: string | null;
  /** 失效时间（Unix 秒） */
  expiresAt: number;
}

function readStored(): SessionState {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return { token: null, expiresAt: 0 };
    }
    const parsed = JSON.parse(raw) as { token?: unknown; expiresAt?: unknown };
    const token = typeof parsed.token === "string" ? parsed.token : null;
    const expiresAt = typeof parsed.expiresAt === "number" ? parsed.expiresAt : 0;
    if (!token || expiresAt * 1000 <= Date.now()) {
      return { token: null, expiresAt: 0 };
    }
    return { token, expiresAt };
  } catch {
    return { token: null, expiresAt: 0 };
  }
}

const initial = readStored();
const state = reactive<SessionState>({ token: initial.token, expiresAt: initial.expiresAt });

/** 只读视图，供组件渲染使用。 */
export const authState = state;

export const isAuthenticated = computed(
  () => Boolean(state.token) && state.expiresAt * 1000 > Date.now(),
);

export function getToken(): string | null {
  if (state.token && state.expiresAt * 1000 <= Date.now()) {
    clearSession();
    return null;
  }
  return state.token;
}

export function setSession(token: string, expiresAt: number): void {
  state.token = token;
  state.expiresAt = expiresAt;
  try {
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify({ token, expiresAt }));
  } catch {
    // sessionStorage 不可用时仅保留内存状态
  }
}

export function clearSession(): void {
  state.token = null;
  state.expiresAt = 0;
  try {
    sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    // 忽略
  }
}