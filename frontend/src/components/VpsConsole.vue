<script setup lang="ts">
import { computed, ref } from "vue";

import { ApiError, describeError } from "@/api/client";
import {
  listServerFiles,
  uploadServerFile,
  type VpsFileEntry,
  type VpsFileList,
  type VpsServer,
  type VpsUploadResult,
  type VpsUploadTask,
} from "@/api/vps";
import VpsTerminal from "@/components/VpsTerminal.vue";

const props = defineProps<{ server: VpsServer }>();
const emit = defineEmits<{ changed: [] }>();

type ConsoleTab = "terminal" | "upload";

const tab = ref<ConsoleTab>("terminal");

const fileInput = ref<HTMLInputElement | null>(null);
const selectedFile = ref<File | null>(null);
const remotePath = ref("");
const mode = ref("0644");
const overwrite = ref(true);
const createParents = ref(true);
const backupExisting = ref(false);
const verify = ref(true);
const uploading = ref(false);
const uploadLoaded = ref(0);
const uploadTotal = ref(0);
const uploadError = ref("");
const uploadNotice = ref("");
const uploadResult = ref<VpsUploadResult | null>(null);
const dragActive = ref(false);
const fileList = ref<VpsFileList | null>(null);
const fileListLoading = ref(false);
const fileListError = ref("");
const showHidden = ref(true);
let uploadTask: VpsUploadTask | null = null;

const uploadPercent = computed(() => {
  if (uploadTotal.value <= 0) return 0;
  return Math.min(100, (uploadLoaded.value / uploadTotal.value) * 100);
});

const resolvedRemote = computed(() => {
  const path = remotePath.value.trim();
  if (!path) return "(未填写)";
  if (path.endsWith("/") && selectedFile.value) {
    return `${path}${selectedFile.value.name}`;
  }
  return path;
});

function statusClass(status: string): string {
  if (status === "online") return "badge--ok";
  if (status === "offline") return "badge--error";
  return "badge--muted";
}

function statusText(status: string): string {
  if (status === "online") return "在线";
  if (status === "offline") return "离线";
  return "未检测";
}

function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes < 1024 ** 4) return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
  return `${(bytes / 1024 ** 4).toFixed(2)} TB`;
}

function formatModified(value: string | null): string {
  if (!value) return "-";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "-" : date.toLocaleString("zh-CN");
}

function defaultBrowsePath(): string {
  const path = remotePath.value.trim();
  if (!path) return "";
  if (path.endsWith("/")) return path.replace(/\/+$/, "") || "/";
  const index = path.lastIndexOf("/");
  return index <= 0 ? "/" : path.slice(0, index);
}

async function loadDirectory(path = defaultBrowsePath(), updateRemotePath = true): Promise<void> {
  if (fileListLoading.value) return;
  fileListLoading.value = true;
  fileListError.value = "";
  try {
    const listing = await listServerFiles(props.server.id, path, showHidden.value);
    fileList.value = listing;
    if (updateRemotePath) {
      remotePath.value = listing.path === "/" ? "/" : `${listing.path.replace(/\/+$/, "")}/`;
    }
  } catch (error) {
    fileListError.value = describeError(error);
  } finally {
    fileListLoading.value = false;
  }
}

function selectTab(next: ConsoleTab): void {
  tab.value = next;
  if (next === "upload" && !fileList.value && !fileListLoading.value) {
    void loadDirectory();
  }
}

function enterDirectory(path: string): void {
  void loadDirectory(path);
}

function selectEntry(entry: VpsFileEntry): void {
  if (entry.kind === "directory") {
    enterDirectory(entry.path);
    return;
  }
  remotePath.value = entry.path;
}

function entryIcon(entry: VpsFileEntry): string {
  if (entry.kind === "directory") return "📁";
  if (entry.is_symlink) return "🔗";
  return "📄";
}

function isSelectedEntry(entry: VpsFileEntry): boolean {
  return remotePath.value.trim().replace(/\/+$/, "") === entry.path;
}

async function copyText(text: string, label: string): Promise<void> {
  let ok = false;
  try {
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch {
    const area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      ok = document.execCommand("copy");
    } finally {
      area.remove();
    }
  }
  uploadNotice.value = ok ? `${label}已复制。` : `${label}复制失败，请手动选择文本复制。`;
}

function openFilePicker(): void {
  fileInput.value?.click();
}

function setFile(file: File): void {
  selectedFile.value = file;
  uploadResult.value = null;
  uploadError.value = "";
  uploadNotice.value = "";
  if (!remotePath.value.trim()) {
    const base = fileList.value?.path;
    remotePath.value = base ? (base === "/" ? "/" : `${base.replace(/\/+$/, "")}/`) : "/";
  }
}

function onFileChange(event: Event): void {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  if (file) {
    setFile(file);
  }
}

function onDrop(event: DragEvent): void {
  dragActive.value = false;
  const file = event.dataTransfer?.files?.[0];
  if (file) {
    setFile(file);
  }
}

function resetUpload(): void {
  selectedFile.value = null;
  uploadResult.value = null;
  uploadError.value = "";
  uploadNotice.value = "";
  uploadLoaded.value = 0;
  uploadTotal.value = 0;
  if (fileInput.value) {
    fileInput.value.value = "";
  }
}

async function startUpload(): Promise<void> {
  if (!selectedFile.value || uploading.value) return;
  uploading.value = true;
  uploadError.value = "";
  uploadNotice.value = "";
  uploadResult.value = null;
  uploadLoaded.value = 0;
  uploadTotal.value = selectedFile.value.size;

  const task = uploadServerFile(
    props.server.id,
    selectedFile.value,
    {
      remotePath: remotePath.value.trim() || "/",
      filename: selectedFile.value.name,
      mode: mode.value,
      overwrite: overwrite.value,
      createParents: createParents.value,
      backupExisting: backupExisting.value,
      verify: verify.value,
    },
    (loaded, total) => {
      uploadLoaded.value = loaded;
      uploadTotal.value = total;
    },
  );
  uploadTask = task;

  try {
    uploadResult.value = await task.promise;
    uploadNotice.value = "上传完成，远端 sha256 校验通过。";
    emit("changed");
    if (fileList.value) {
      void loadDirectory(fileList.value.path, false);
    }
  } catch (error) {
    if (error instanceof ApiError && error.code === "aborted") {
      uploadNotice.value = "上传已取消。";
    } else {
      uploadError.value = describeError(error);
      emit("changed");
    }
  } finally {
    uploading.value = false;
    uploadTask = null;
  }
}

function cancelUpload(): void {
  uploadTask?.abort();
}

function notifyChanged(): void {
  emit("changed");
}
</script>

<template>
  <section id="vps-ssh-console" class="card vps-console">
    <div class="card-header">
      <div>
        <h2 class="card-title">
          SSH 终端与文件
          <span class="badge" :class="statusClass(props.server.status)">{{ statusText(props.server.status) }}</span>
        </h2>
        <p class="card-text cell-mono">
          {{ props.server.ssh_user }}@{{ props.server.host }}:{{ props.server.ssh_port }}
          · {{ props.server.auth_method === "password" ? "密码已加密保存" : "私钥已加密保存" }}
        </p>
      </div>
      <div class="card-actions">
        <button class="button button--small button--ghost" type="button" @click="notifyChanged">刷新状态</button>
      </div>
    </div>

    <div class="node-status-tabs console-tabs">
      <button class="node-status-tab" :class="{ 'is-active': tab === 'terminal' }" type="button" @click="selectTab('terminal')">
        SSH 终端
      </button>
      <button class="node-status-tab" :class="{ 'is-active': tab === 'upload' }" type="button" @click="selectTab('upload')">
        上传文件
      </button>
    </div>

    <div v-show="tab === 'terminal'" style="margin-top: 12px">
      <VpsTerminal :server="props.server" @changed="notifyChanged" />
    </div>

    <div v-if="tab === 'upload'" style="margin-top: 12px">
      <div
        class="upload-drop"
        :class="{ 'is-active': dragActive }"
        @dragover.prevent="dragActive = true"
        @dragleave.prevent="dragActive = false"
        @drop.prevent="onDrop"
      >
        <input ref="fileInput" class="upload-input" type="file" @change="onFileChange" />
        <p>把文件拖到这里，或 <button class="link" type="button" @click="openFilePicker">选择文件</button></p>
        <p class="hint">不限制文件大小；实际受 VPS 磁盘、网络和代理层限制。上传走 SFTP over SSH。</p>
        <p v-if="selectedFile" class="cell-mono">{{ selectedFile.name }} · {{ formatSize(selectedFile.size) }}</p>
      </div>

      <div class="form-grid" style="margin-top: 14px">
        <div class="field field--wide">
          <span class="field-label">远程路径</span>
          <div class="remote-path-row">
            <input v-model="remotePath" class="input" placeholder="留空使用登录用户主目录，例如 /root/" @keyup.enter="loadDirectory()" />
            <button class="button button--small button--ghost" type="button" :disabled="fileListLoading" @click="loadDirectory()">
              {{ fileListLoading ? "读取中…" : "浏览目录" }}
            </button>
          </div>
          <span class="hint">以 / 结尾时自动追加文件名；目标：{{ resolvedRemote }}</span>
        </div>
        <label class="field">
          <span class="field-label">文件权限</span>
          <select v-model="mode" class="input">
            <option value="0644">0644</option>
            <option value="0600">0600</option>
            <option value="0755">0755</option>
          </select>
        </label>
        <label class="field field--checkbox">
          <input v-model="overwrite" type="checkbox" />
          <span>覆盖已存在文件</span>
        </label>
        <label class="field field--checkbox">
          <input v-model="createParents" type="checkbox" />
          <span>自动创建父目录</span>
        </label>
        <label class="field field--checkbox">
          <input v-model="backupExisting" type="checkbox" />
          <span>覆盖前备份原文件</span>
        </label>
        <label class="field field--checkbox">
          <input v-model="verify" type="checkbox" />
          <span>上传后校验 sha256</span>
        </label>
      </div>

      <div class="remote-browser" style="margin-top: 14px">
        <div class="remote-browser__toolbar">
          <div>
            <span class="field-label">远程文件列表</span>
            <span class="cell-mono remote-browser__path">{{ fileList?.path ?? (defaultBrowsePath() || "登录用户主目录") }}</span>
          </div>
          <div class="card-actions">
            <label class="remote-browser__toggle">
              <input
                v-model="showHidden"
                type="checkbox"
                :disabled="fileListLoading"
                @change="loadDirectory(fileList?.path ?? defaultBrowsePath(), false)"
              />
              <span>显示隐藏文件</span>
            </label>
            <button
              class="button button--small button--ghost"
              type="button"
              :disabled="fileListLoading"
              @click="loadDirectory(fileList?.path ?? defaultBrowsePath(), false)"
            >
              刷新
            </button>
          </div>
        </div>

        <p v-if="fileListLoading" class="hint">正在读取远程目录…</p>
        <p v-else-if="fileListError" class="alert alert--error">{{ fileListError }}</p>
        <template v-else-if="fileList">
          <div class="remote-browser__table">
            <table class="remote-file-table">
              <thead>
                <tr>
                  <th>名称</th>
                  <th>大小</th>
                  <th>权限</th>
                  <th>修改时间</th>
                </tr>
              </thead>
              <tbody>
                <tr v-if="fileList.parent" class="remote-file-row remote-file-row--parent">
                  <td colspan="4">
                    <button class="remote-file-name" type="button" @click="enterDirectory(fileList.parent ?? '/')">
                      ⬑ 上级目录
                    </button>
                  </td>
                </tr>
                <tr
                  v-for="entry in fileList.entries"
                  :key="entry.path"
                  class="remote-file-row"
                  :class="{ 'is-selected': isSelectedEntry(entry) }"
                >
                  <td>
                    <button class="remote-file-name" type="button" :title="entry.path" @click="selectEntry(entry)">
                      <span class="remote-file-icon" aria-hidden="true">{{ entryIcon(entry) }}</span>
                      <span>{{ entry.name }}<template v-if="entry.kind === 'directory'">/</template></span>
                      <span v-if="entry.is_symlink" class="hint"> ↗</span>
                    </button>
                  </td>
                  <td>{{ entry.kind === "directory" ? "-" : formatSize(entry.size) }}</td>
                  <td class="cell-mono">{{ entry.mode ?? "-" }}</td>
                  <td>{{ formatModified(entry.modified_at) }}</td>
                </tr>
              </tbody>
            </table>
            <p v-if="!fileList.entries.length" class="hint">目录为空。</p>
          </div>
          <p v-if="fileList.truncated" class="hint">目录内容较多，仅显示前 2000 项。</p>
          <p class="hint">点击目录进入并设为上传目标；点击文件可直接选中为上传路径。</p>
        </template>
      </div>

      <div class="card-actions" style="margin-top: 14px">
        <button class="button" type="button" :disabled="!selectedFile || uploading" @click="startUpload">
          {{ uploading ? "上传中…" : "开始上传" }}
        </button>
        <button v-if="uploading" class="button button--ghost" type="button" @click="cancelUpload">取消</button>
        <button v-if="selectedFile && !uploading" class="button button--ghost" type="button" @click="resetUpload">移除文件</button>
      </div>

      <div v-if="uploading || uploadPercent > 0" class="upload-progress">
        <div class="upload-progress-bar" :style="{ width: `${uploadPercent}%` }"></div>
      </div>
      <p v-if="uploading" class="hint">
        {{ uploadPercent >= 100 ? "浏览器发送完成，等待服务器写入并校验…" : `已发送 ${formatSize(uploadLoaded)} / ${formatSize(uploadTotal)}（${uploadPercent.toFixed(0)}%）` }}
      </p>
      <p v-if="uploadError" class="alert alert--error">{{ uploadError }}</p>
      <p v-if="uploadNotice" class="alert">{{ uploadNotice }}</p>

      <div v-if="uploadResult" class="mono-block" style="margin-top: 12px">
        <div>远程路径：{{ uploadResult.remote_path }}</div>
        <div>大小：{{ formatSize(uploadResult.size) }} · 权限：{{ uploadResult.mode }} · 用时 {{ formatDuration(uploadResult.duration_ms) }}</div>
        <div>sha256：{{ uploadResult.sha256 }}</div>
        <div v-if="uploadResult.backup_path">原文件备份：{{ uploadResult.backup_path }}</div>
        <div class="card-actions" style="margin-top: 8px">
          <button class="button button--small button--ghost" type="button" @click="copyText(uploadResult.remote_path, '远程路径')">复制路径</button>
          <button class="button button--small button--ghost" type="button" @click="copyText(uploadResult.sha256, 'sha256')">复制 sha256</button>
        </div>
      </div>
    </div>
  </section>
</template>

<style scoped>
.vps-console {
  margin-top: 16px;
}

.console-tabs {
  margin-top: 12px;
}

.remote-path-row {
  display: flex;
  gap: 8px;
}

.remote-path-row .input {
  flex: 1;
  min-width: 0;
}

.remote-browser {
  border: 1px solid var(--color-border);
  border-radius: 8px;
  overflow: hidden;
}

.remote-browser__toolbar {
  align-items: center;
  background: #fafbfc;
  border-bottom: 1px solid var(--color-border);
  display: flex;
  gap: 12px;
  justify-content: space-between;
  padding: 10px 12px;
}

.remote-browser__path {
  color: var(--color-text-muted);
  margin-left: 8px;
}

.remote-browser__toggle {
  align-items: center;
  color: var(--color-text-muted);
  display: flex;
  font-size: 12px;
  gap: 6px;
}

.remote-browser__table {
  max-height: 320px;
  overflow: auto;
}

.remote-file-table {
  border-collapse: collapse;
  font-size: 12px;
  width: 100%;
}

.remote-file-table th {
  background: #fafbfc;
  color: var(--color-text-muted);
  font-weight: 500;
  position: sticky;
  text-align: left;
  top: 0;
}

.remote-file-table th,
.remote-file-table td {
  border-bottom: 1px solid var(--color-border);
  padding: 7px 10px;
  white-space: nowrap;
}

.remote-file-table tr:last-child td {
  border-bottom: 0;
}

.remote-file-row:hover {
  background: #f7f9fc;
}

.remote-file-row.is-selected {
  background: #eaf1ff;
}

.remote-file-row--parent {
  background: #fbfcfe;
}

.remote-file-name {
  align-items: center;
  background: transparent;
  border: 0;
  color: var(--color-text);
  cursor: pointer;
  display: inline-flex;
  font-size: 12px;
  gap: 6px;
  padding: 0;
  text-align: left;
}

.remote-file-name:hover {
  color: var(--color-primary);
}

.remote-file-icon {
  text-align: center;
  width: 16px;
}

.remote-browser > .hint,
.remote-browser > .alert,
.remote-browser__table > .hint {
  display: block;
  margin: 10px 12px;
}

.upload-drop {
  background: #fafbfc;
  border: 1px dashed var(--color-border);
  border-radius: 8px;
  padding: 18px;
  text-align: center;
}

.upload-drop.is-active {
  background: #eef4ff;
  border-color: var(--color-primary);
}

.upload-input {
  display: none;
}

.upload-drop .hint {
  margin-top: 6px;
}

.upload-progress {
  background: #eef1f6;
  border-radius: 999px;
  height: 8px;
  margin-top: 12px;
  overflow: hidden;
}

.upload-progress-bar {
  background: var(--color-primary);
  height: 100%;
  transition: width 0.2s ease;
}
</style>
