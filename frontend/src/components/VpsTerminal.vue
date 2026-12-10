<script setup lang="ts">
/** 交互式 SSH 终端：xterm.js + WebSocket PTY。
 *
 * 登录令牌通过 WebSocket 子协议传递（``["proxyhub.v1", token]``），
 * 不放进 URL，避免出现在 Nginx / 代理访问日志里。
 */

import { nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";

import { apiUrl } from "@/api/client";
import type { VpsServer } from "@/api/vps";
import { getToken } from "@/auth/session";

const props = defineProps<{ server: VpsServer }>();
const emit = defineEmits<{ changed: [] }>();

type ConnectionState = "idle" | "connecting" | "connected" | "closed" | "error";

const host = ref<HTMLDivElement | null>(null);
const state = ref<ConnectionState>("idle");
const message = ref("");
const fontSize = ref(13);

let term: Terminal | null = null;
let fitAddon: FitAddon | null = null;
let socket: WebSocket | null = null;
let dataSubscription: { dispose(): void } | null = null;
let resizeObserver: ResizeObserver | null = null;
let intentionalClose = false;
let fitFrame = 0;
let lastSize = { cols: 0, rows: 0 };

const encoder = new TextEncoder();

const statusText = (): string => {
  if (state.value === "connecting") return "正在连接…";
  if (state.value === "connected") return "已连接";
  if (state.value === "closed") return "已断开";
  if (state.value === "error") return "连接失败";
  return "未连接";
};

function ensureTerminal(): Terminal | null {
  if (!host.value) return null;
  if (term) return term;
  const instance = new Terminal({
    cursorBlink: true,
    fontFamily: 'Consolas, "Cascadia Mono", "Courier New", monospace',
    fontSize: fontSize.value,
    lineHeight: 1.2,
    scrollback: 8000,
    theme: {
      background: "#0b1220",
      foreground: "#dbeafe",
      cursor: "#93c5fd",
      selectionBackground: "#1e3a8a80",
      black: "#1e293b",
      brightBlack: "#475569",
    },
  });
  fitAddon = new FitAddon();
  instance.loadAddon(fitAddon);
  instance.open(host.value);
  dataSubscription = instance.onData((data) => sendBytes(data));
  instance.onResize(({ cols, rows }) => sendResize(cols, rows));
  instance.attachCustomKeyEventHandler((event) => {
    if (event.type !== "keydown" || !event.ctrlKey || !event.shiftKey) return true;
    const key = event.key.toLowerCase();
    if (key === "c") {
      if (!instance.hasSelection()) return true;
      void copySelection();
      return false;
    }
    if (key === "v") {
      void pasteClipboard();
      return false;
    }
    return true;
  });
  term = instance;
  return instance;
}

function sendBytes(text: string): void {
  if (!socket || socket.readyState !== WebSocket.OPEN) return;
  socket.send(encoder.encode(text));
}

function sendResize(cols: number, rows: number): void {
  if (!socket || socket.readyState !== WebSocket.OPEN) return;
  if (cols < 2 || rows < 2) return;
  if (lastSize.cols === cols && lastSize.rows === rows) return;
  lastSize = { cols, rows };
  socket.send(JSON.stringify({ type: "resize", cols, rows }));
}

function fitTerminal(): void {
  if (!fitAddon || !host.value) return;
  if (!host.value.offsetWidth || !host.value.offsetHeight) return;
  try {
    fitAddon.fit();
  } catch {
    // 元素暂时不可见时忽略
  }
}

function scheduleFit(): void {
  if (fitFrame) cancelAnimationFrame(fitFrame);
  fitFrame = requestAnimationFrame(() => {
    fitFrame = 0;
    fitTerminal();
  });
}

function terminalUrl(): string {
  const url = new URL(
    apiUrl(`/vps/servers/${props.server.id}/terminal`),
    window.location.href,
  );
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  if (term) {
    url.searchParams.set("cols", String(term.cols));
    url.searchParams.set("rows", String(term.rows));
  }
  return url.toString();
}

function closeSocket(): void {
  if (!socket) return;
  const current = socket;
  socket = null;
  current.onopen = null;
  current.onmessage = null;
  current.onclose = null;
  current.onerror = null;
  if (current.readyState === WebSocket.OPEN || current.readyState === WebSocket.CONNECTING) {
    current.close();
  }
}

function writeNotice(text: string, color = "33"): void {
  term?.writeln(`\r\n\x1b[${color}m${text}\x1b[0m`);
}

async function connect(): Promise<void> {
  const instance = ensureTerminal();
  if (!instance) return;
  closeSocket();
  intentionalClose = false;
  lastSize = { cols: 0, rows: 0 };
  message.value = "";

  const token = getToken();
  if (!token) {
    state.value = "error";
    message.value = "登录已失效，请重新登录后再打开终端。";
    return;
  }

  state.value = "connecting";
  await nextTick();
  fitTerminal();
  instance.reset();

  let ws: WebSocket;
  try {
    ws = new WebSocket(terminalUrl(), ["proxyhub.v1", token]);
  } catch (error) {
    state.value = "error";
    message.value = `无法创建 WebSocket：${(error as Error).message}`;
    writeNotice(message.value, "31");
    return;
  }
  ws.binaryType = "arraybuffer";
  socket = ws;

  ws.onopen = () => {
    if (socket !== ws) return;
    state.value = "connected";
    message.value = "";
    sendResize(instance.cols, instance.rows);
    instance.focus();
    emit("changed");
  };

  ws.onmessage = (event: MessageEvent<string | ArrayBuffer>) => {
    if (typeof event.data === "string") {
      handleControlMessage(event.data);
      return;
    }
    instance.write(new Uint8Array(event.data));
  };

  ws.onclose = (event: CloseEvent) => {
    if (socket !== ws) return;
    socket = null;
    if (intentionalClose) return;
    if (state.value === "error") return;
    state.value = "closed";
    const hints: Record<number, string> = {
      4400: "终端协议不受支持。",
      4401: "登录已失效，请重新登录。",
      4404: "服务器记录不存在。",
      1006: "连接被中断，可能是网络断开、登录过期或服务器拒绝连接。",
    };
    message.value = hints[event.code] ?? `SSH 会话已断开（代码 ${event.code}）。`;
    writeNotice(message.value, event.code === 1000 ? "90" : "33");
    emit("changed");
  };

  ws.onerror = () => {
    if (socket !== ws) return;
    message.value = "WebSocket 连接异常。";
  };
}

function handleControlMessage(raw: string): void {
  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return;
  }
  const kind = payload.type;
  if (kind === "status" && payload.state === "connecting") {
    state.value = "connecting";
    return;
  }
  if (kind === "ready") {
    state.value = "connected";
    message.value = "";
    term?.focus();
    return;
  }
  if (kind === "exit") {
    state.value = "closed";
    const code = typeof payload.code === "number" ? payload.code : null;
    message.value = code === null ? "远端会话已结束。" : `远端会话已结束（退出码 ${code}）。`;
    writeNotice(message.value, code === 0 || code === null ? "90" : "33");
    return;
  }
  if (kind === "error") {
    state.value = "error";
    message.value = typeof payload.message === "string" ? payload.message : "SSH 连接失败。";
    writeNotice(message.value, "31");
  }
}

async function disconnect(): Promise<void> {
  intentionalClose = true;
  closeSocket();
  state.value = "idle";
  writeNotice("已手动断开。", "90");
}

async function reconnect(): Promise<void> {
  await connect();
}

function clearTerminal(): void {
  term?.clear();
}

function changeFontSize(delta: number): void {
  const next = Math.min(24, Math.max(10, fontSize.value + delta));
  if (next === fontSize.value) return;
  fontSize.value = next;
  if (term) term.options.fontSize = next;
  scheduleFit();
}

async function copySelection(): Promise<void> {
  const selected = term?.getSelection() ?? "";
  if (!selected) {
    message.value = "请先用鼠标选中要复制的文本。";
    return;
  }
  try {
    await navigator.clipboard.writeText(selected);
    message.value = "已复制选中内容。";
  } catch {
    message.value = "复制失败，请使用浏览器菜单复制。";
  }
}

async function pasteClipboard(): Promise<void> {
  if (state.value !== "connected") {
    message.value = "终端未连接，无法粘贴。";
    return;
  }
  try {
    const text = await navigator.clipboard.readText();
    if (!text) return;
    term?.paste(text);
    term?.focus();
  } catch {
    message.value = "浏览器拒绝读取剪贴板，请直接用 Ctrl+V 粘贴。";
  }
}

onMounted(async () => {
  ensureTerminal();
  await nextTick();
  scheduleFit();
  if (host.value) {
    resizeObserver = new ResizeObserver(scheduleFit);
    resizeObserver.observe(host.value);
  }
  window.addEventListener("resize", scheduleFit);
  await connect();
});

watch(
  () => props.server.id,
  async () => {
    await connect();
  },
);

onBeforeUnmount(() => {
  intentionalClose = true;
  window.removeEventListener("resize", scheduleFit);
  resizeObserver?.disconnect();
  resizeObserver = null;
  if (fitFrame) cancelAnimationFrame(fitFrame);
  closeSocket();
  dataSubscription?.dispose();
  dataSubscription = null;
  term?.dispose();
  term = null;
  fitAddon = null;
});
</script>

<template>
  <div class="vps-terminal">
    <div class="vps-terminal__toolbar">
      <span class="vps-terminal__status" :class="`is-${state}`">
        <span class="vps-terminal__dot"></span>{{ statusText() }}
      </span>
      <span class="hint vps-terminal__hint">
        支持 vim / top / Ctrl+C / Tab 补全；Ctrl+Shift+C 复制，Ctrl+Shift+V 粘贴。
      </span>
      <div class="vps-terminal__actions">
        <button class="button button--small button--ghost" type="button" @click="changeFontSize(-1)">A-</button>
        <button class="button button--small button--ghost" type="button" @click="changeFontSize(1)">A+</button>
        <button class="button button--small button--ghost" type="button" @click="copySelection">复制</button>
        <button class="button button--small button--ghost" type="button" @click="pasteClipboard">粘贴</button>
        <button class="button button--small button--ghost" type="button" @click="clearTerminal">清屏</button>
        <button
          v-if="state === 'connected' || state === 'connecting'"
          class="button button--small button--ghost"
          type="button"
          @click="disconnect"
        >
          断开
        </button>
        <button v-else class="button button--small" type="button" @click="reconnect">重新连接</button>
      </div>
    </div>
    <p v-if="message" class="vps-terminal__message" :class="{ 'is-error': state === 'error' }">{{ message }}</p>
    <div ref="host" class="vps-terminal__host"></div>
  </div>
</template>

<style scoped>
.vps-terminal {
  border: 1px solid #1e293b;
  border-radius: 8px;
  overflow: hidden;
}

.vps-terminal__toolbar {
  align-items: center;
  background: #111827;
  border-bottom: 1px solid #1e293b;
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  padding: 8px 10px;
}

.vps-terminal__status {
  align-items: center;
  color: #cbd5f5;
  display: inline-flex;
  font-size: 12px;
  gap: 6px;
}

.vps-terminal__dot {
  background: #64748b;
  border-radius: 50%;
  display: inline-block;
  height: 8px;
  width: 8px;
}

.vps-terminal__status.is-connecting .vps-terminal__dot {
  background: #facc15;
}

.vps-terminal__status.is-connected .vps-terminal__dot {
  background: #34d399;
}

.vps-terminal__status.is-error .vps-terminal__dot {
  background: #f87171;
}

.vps-terminal__status.is-closed .vps-terminal__dot {
  background: #94a3b8;
}

.vps-terminal__hint {
  color: #94a3b8;
  flex: 1;
  min-width: 180px;
}

.vps-terminal__actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.vps-terminal__message {
  background: #1e293b;
  color: #e2e8f0;
  font-size: 12px;
  margin: 0;
  padding: 6px 10px;
}

.vps-terminal__message.is-error {
  background: #7f1d1d;
  color: #fee2e2;
}

.vps-terminal__host {
  background: #0b1220;
  height: 520px;
  padding: 8px;
}

.vps-terminal__host :deep(.xterm) {
  height: 100%;
}
</style>
