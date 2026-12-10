/** 统一的 HTTP 请求封装。
 *
 * 管理接口需要认证：这里统一附加 ``Authorization: Bearer`` 头；
 * 一旦收到 401 就清除本地登录状态，由路由守卫跳转到登录页。
 * 登录页本身调用 ``/auth/login`` 时没有令牌，行为与普通请求一致。
 */

import { clearSession, getToken } from "@/auth/session";

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? "/api").replace(/\/+$/, "");

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status: number, code = "error") {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export interface PageMeta {
  page: number;
  page_size: number;
  total: number;
  total_pages: number;
}

export interface Page<T> {
  items: T[];
  meta: PageMeta;
}

export type QueryValue = string | number | boolean | undefined | null;

/** 拼接完整的接口地址。 */
export function apiUrl(path: string): string {
  const normalized = path.startsWith("/") ? path : `/${path}`;
  return `${API_BASE_URL}${normalized}`;
}

/** 生成查询字符串，自动跳过空值。 */
export function buildQuery(params: Record<string, QueryValue>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") {
      continue;
    }
    search.set(key, String(value));
  }
  const query = search.toString();
  return query ? `?${query}` : "";
}

async function readErrorMessage(response: Response): Promise<string> {
  try {
    const payload: unknown = await response.json();
    if (payload && typeof payload === "object" && "detail" in payload) {
      const detail = (payload as { detail: unknown }).detail;
      if (typeof detail === "string") {
        return detail;
      }
      if (Array.isArray(detail) && detail.length > 0) {
        const first = detail[0] as { msg?: string; loc?: unknown[] };
        const field = Array.isArray(first?.loc) ? first.loc.filter((part) => part !== "body").join(".") : "";
        return field ? `${field}: ${first?.msg ?? "参数不合法"}` : (first?.msg ?? "参数不合法");
      }
    }
  } catch {
    // 响应体不是 JSON 时忽略，使用通用提示
  }
  return `请求失败（HTTP ${response.status}）`;
}

/** 构造带认证信息的请求头。 */
function buildHeaders(extra?: HeadersInit, accept = "application/json"): Headers {
  const headers = new Headers(extra);
  headers.set("Accept", accept);
  const token = getToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  return headers;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(apiUrl(path), {
      ...init,
      headers: buildHeaders(init?.headers),
    });
  } catch (error) {
    throw new ApiError(`无法连接后端服务：${(error as Error).message}`, 0, "network");
  }

  if (response.status === 401) {
    // 令牌过期或被拒绝：清除本地状态，避免继续发送无效请求
    clearSession();
  }

  if (!response.ok) {
    let code = "error";
    try {
      const payload = (await response.clone().json()) as { code?: string };
      if (payload?.code) {
        code = payload.code;
      }
    } catch {
      // 忽略非 JSON 错误体
    }
    throw new ApiError(await readErrorMessage(response), response.status, code);
  }

  if (response.status === 204) {
    return undefined as T;
  }
  const text = await response.text();
  if (!text) {
    return undefined as T;
  }
  return JSON.parse(text) as T;
}

function jsonInit(method: string, body?: unknown): RequestInit {
  return {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  };
}

/** 下载二进制/文本响应（需要认证，因此不能直接用 <a href>）。 */
export async function apiDownload(path: string, accept = "application/x-yaml"): Promise<Blob> {
  let response: Response;
  try {
    response = await fetch(apiUrl(path), { headers: buildHeaders(undefined, accept) });
  } catch (error) {
    throw new ApiError(`无法连接后端服务：${(error as Error).message}`, 0, "network");
  }

  if (response.status === 401) {
    clearSession();
  }
  if (!response.ok) {
    throw new ApiError(await readErrorMessage(response), response.status);
  }
  return response.blob();
}

/** 发起 GET 请求。 */
export function apiGet<T>(path: string): Promise<T> {
  return request<T>(path);
}

/** 发起 POST 请求。 */
export function apiPost<T>(path: string, body?: unknown): Promise<T> {
  return request<T>(path, jsonInit("POST", body));
}

/** 发起 PUT 请求。 */
export function apiPut<T>(path: string, body?: unknown): Promise<T> {
  return request<T>(path, jsonInit("PUT", body));
}

/** 发起 PATCH 请求。 */
export function apiPatch<T>(path: string, body?: unknown): Promise<T> {
  return request<T>(path, jsonInit("PATCH", body));
}

/** 发起 DELETE 请求。 */
export function apiDelete<T>(path: string): Promise<T> {
  return request<T>(path, { method: "DELETE" });
}

/** 把异常转换为可展示的提示文本。 */
export function describeError(error: unknown): string {
  if (error instanceof ApiError) {
    return error.message;
  }
  return error instanceof Error ? error.message : String(error);
}
