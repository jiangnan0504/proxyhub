<script setup lang="ts">
import { computed, onMounted, reactive, ref } from "vue";

import {
  OPERATION_LABELS,
  TRIGGER_LABELS,
  createBackup,
  deleteBackup,
  downloadBackupBlob,
  formatBytes,
  listBackups,
  listOperations,
  pruneBackups,
  restoreBackup,
  verifyBackup,
  type BackupInfo,
  type BackupList,
  type BackupOperation,
  type BackupVerification,
  type RestoreResult,
} from "@/api/backups";
import { describeError } from "@/api/client";
import AppModal from "@/components/AppModal.vue";

const backups = ref<BackupInfo[]>([]);
const summary = ref<BackupList | null>(null);
const operations = ref<BackupOperation[]>([]);

const loading = ref(false);
const listError = ref("");
const actionError = ref("");
const actionMessage = ref("");
const busyAction = ref("");
const busyName = ref("");

const verification = ref<BackupVerification | null>(null);
const restoreTarget = ref<BackupInfo | null>(null);
const restoreResult = ref<RestoreResult | null>(null);
const deleteTarget = ref<BackupInfo | null>(null);
const restoreForm = reactive({ reason: "", acknowledge: false });
const restoring = ref(false);
const restoreError = ref("");

/** 备份中可能含明文节点凭据的份数（生成的 mihomo.yaml）。 */
const sensitiveCount = computed(
  () => backups.value.filter((item) => item.contains_plaintext_credentials).length,
);

function formatTime(value: string | null): string {
  if (!value) {
    return "—";
  }
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString("zh-CN");
}

function operationLabel(operation: string): string {
  return OPERATION_LABELS[operation] ?? operation;
}

function triggerLabel(trigger: string): string {
  return TRIGGER_LABELS[trigger] ?? trigger;
}

function operationClass(status: string): string {
  if (status === "success") {
    return "badge--ok";
  }
  return status === "failed" ? "badge--error" : "badge--muted";
}

async function loadBackups(): Promise<void> {
  try {
    summary.value = await listBackups();
    backups.value = summary.value.items;
    listError.value = "";
  } catch (error) {
    listError.value = describeError(error);
    backups.value = [];
    summary.value = null;
  }
}

async function loadOperations(): Promise<void> {
  try {
    const page = await listOperations(50);
    operations.value = page.items;
  } catch {
    operations.value = [];
  }
}

async function refreshAll(): Promise<void> {
  loading.value = true;
  actionError.value = "";
  try {
    await Promise.all([loadBackups(), loadOperations()]);
  } finally {
    loading.value = false;
  }
}

async function handleCreate(): Promise<void> {
  busyAction.value = "create";
  actionError.value = "";
  actionMessage.value = "";
  try {
    const result = await createBackup();
    actionMessage.value =
      `已创建备份 ${result.name}（${result.file_count} 个文件，${formatBytes(result.size_bytes)}，` +
      `节点 ${result.node_count} 个，订阅 ${result.subscription_count} 个）` +
      (result.pruned.length ? `；已按保留策略删除 ${result.pruned.length} 个旧文件` : "");
    await refreshAll();
  } catch (error) {
    actionError.value = describeError(error);
  } finally {
    busyAction.value = "";
  }
}

async function handleVerify(backup: BackupInfo): Promise<void> {
  busyAction.value = "verify";
  busyName.value = backup.name;
  actionError.value = "";
  actionMessage.value = "";
  try {
    verification.value = await verifyBackup(backup.name);
  } catch (error) {
    actionError.value = describeError(error);
  } finally {
    busyAction.value = "";
    busyName.value = "";
  }
}

async function handleDownload(backup: BackupInfo): Promise<void> {
  busyAction.value = "download";
  busyName.value = backup.name;
  actionError.value = "";
  try {
    const blob = await downloadBackupBlob(backup.name);
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = backup.name;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
    actionMessage.value = `已开始下载 ${backup.name}（含敏感数据，请勿上传到公开位置）`;
  } catch (error) {
    actionError.value = describeError(error);
  } finally {
    busyAction.value = "";
    busyName.value = "";
  }
}

function openRestore(backup: BackupInfo): void {
  restoreTarget.value = backup;
  restoreForm.reason = "";
  restoreForm.acknowledge = false;
  restoreError.value = "";
  restoreResult.value = null;
}

async function confirmRestore(): Promise<void> {
  const target = restoreTarget.value;
  if (!target || !restoreForm.acknowledge) {
    return;
  }
  restoring.value = true;
  restoreError.value = "";
  try {
    restoreResult.value = await restoreBackup(target.name, {
      confirm: true,
      reason: restoreForm.reason.trim() || undefined,
    });
    await refreshAll();
  } catch (error) {
    restoreError.value = describeError(error);
  } finally {
    restoring.value = false;
  }
}

function closeRestore(): void {
  restoreTarget.value = null;
  restoreResult.value = null;
  restoreError.value = "";
}

async function handleDelete(): Promise<void> {
  const target = deleteTarget.value;
  if (!target) {
    return;
  }
  busyAction.value = "delete";
  busyName.value = target.name;
  actionError.value = "";
  actionMessage.value = "";
  try {
    const result = await deleteBackup(target.name);
    actionMessage.value = `已删除 ${result.removed_files.length} 个文件：${target.name}`;
    deleteTarget.value = null;
    await refreshAll();
  } catch (error) {
    actionError.value = describeError(error);
  } finally {
    busyAction.value = "";
    busyName.value = "";
  }
}

async function handlePrune(): Promise<void> {
  busyAction.value = "prune";
  actionError.value = "";
  actionMessage.value = "";
  try {
    const result = await pruneBackups();
    actionMessage.value =
      result.removed.length === 0
        ? `没有需要清理的备份（保留份数：${result.retention_count}）`
        : `已清理 ${result.removed.length} 个文件，保留 ${result.kept.length} 份备份`;
    await refreshAll();
  } catch (error) {
    actionError.value = describeError(error);
  } finally {
    busyAction.value = "";
  }
}

onMounted(() => {
  void refreshAll();
});
</script>

<template>
  <div class="page">
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">备份与恢复</h2>
          <p class="card-text">
            在本地（或 compose 挂载的备份目录）生成数据库与生成配置的一致性备份。
            数据库快照使用 SQLite 在线备份 API，因此即使实例正在运行、数据库处于 WAL 模式，
            备份内容也是一致的，而不是简单复制数据库文件。
          </p>
        </div>
        <div class="card-actions">
          <button
            class="button"
            type="button"
            :disabled="busyAction === 'create' || loading"
            @click="handleCreate"
          >
            {{ busyAction === "create" ? "备份中…" : "立即备份" }}
          </button>
          <button
            class="button button--ghost"
            type="button"
            :disabled="busyAction === 'prune' || loading"
            @click="handlePrune"
          >
            {{ busyAction === "prune" ? "清理中…" : "按保留策略清理" }}
          </button>
        </div>
      </div>

      <p class="alert alert--warning">
        备份归档属于敏感数据：除了订阅地址（密文），还可能包含生成的
        <span class="cell-mono">mihomo.yaml</span>，其中有明文的节点凭据。
        下载与恢复都只允许管理员操作，请把备份文件与加密密钥分开保管。
      </p>

      <div v-if="summary" class="stats">
        <div class="stat">
          <span class="stat-label">备份份数</span>
          <span class="stat-value">{{ backups.length }}</span>
        </div>
        <div class="stat">
          <span class="stat-label">保留份数</span>
          <span class="stat-value">{{ summary.retention_count }}</span>
        </div>
        <div class="stat">
          <span class="stat-label">含明文节点凭据</span>
          <span class="stat-value">{{ sensitiveCount }}</span>
        </div>
        <div class="stat">
          <span class="stat-label">恢复前自动备份</span>
          <span class="stat-value">{{ summary.pre_restore_backup ? "已开启" : "已关闭" }}</span>
        </div>
      </div>

      <p v-if="summary" class="form-section-hint">
        备份目录（容器内）：<span class="cell-mono">{{ summary.backup_dir }}</span>
        ｜包含生成配置：{{ summary.include_config ? "是" : "否" }}
        ｜默认不包含 .env、日志与加密密钥。
      </p>

      <p v-if="actionMessage" class="alert alert--warning">{{ actionMessage }}</p>
      <p v-if="actionError" class="alert alert--error">{{ actionError }}</p>

      <p v-if="loading" class="hint">加载中…</p>
      <p v-else-if="listError" class="alert alert--error">{{ listError }}</p>
      <p v-else-if="backups.length === 0" class="hint">
        备份目录中还没有备份。点击“立即备份”会创建第一份备份。
      </p>

      <table v-else class="table">
        <thead>
          <tr>
            <th>备份文件</th>
            <th>创建时间</th>
            <th>大小</th>
            <th>文件数</th>
            <th>迁移版本</th>
            <th>敏感数据</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in backups" :key="item.name">
            <td>
              <div class="cell-title cell-mono">{{ item.name }}</div>
              <div v-if="!item.manifest_present" class="cell-sub cell-sub--error">
                缺少同名清单文件，无法校验或恢复
              </div>
            </td>
            <td>{{ formatTime(item.created_at) }}</td>
            <td>{{ formatBytes(item.size_bytes) }}</td>
            <td>{{ item.file_count }}</td>
            <td class="cell-mono">{{ item.database_revision || "—" }}</td>
            <td>
              <span
                class="badge"
                :class="item.contains_plaintext_credentials ? 'badge--warning' : 'badge--muted'"
              >
                {{ item.contains_plaintext_credentials ? "含明文节点凭据" : "仅密文与元数据" }}
              </span>
            </td>
            <td>
              <div class="row-actions">
                <button
                  class="button button--small button--ghost"
                  type="button"
                  :disabled="busyAction !== ''"
                  @click="handleVerify(item)"
                >
                  {{ busyAction === "verify" && busyName === item.name ? "校验中…" : "校验" }}
                </button>
                <button
                  class="button button--small button--ghost"
                  type="button"
                  :disabled="busyAction !== ''"
                  @click="handleDownload(item)"
                >
                  {{ busyAction === "download" && busyName === item.name ? "下载中…" : "下载" }}
                </button>
                <button
                  class="button button--small"
                  type="button"
                  :disabled="busyAction !== '' || !item.manifest_present"
                  @click="openRestore(item)"
                >
                  恢复
                </button>
                <button
                  class="button button--small button--danger"
                  type="button"
                  :disabled="busyAction !== ''"
                  @click="deleteTarget = item"
                >
                  删除
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">备份与恢复审计记录</h2>
          <p class="card-text">
            恢复过程会替换数据库文件，因此审计记录保存在独立的追加式日志里
            （日志目录不参与恢复），恢复完成后记录依然存在。内容已统一脱敏。
          </p>
        </div>
        <div class="card-actions">
          <button class="button button--ghost button--small" type="button" @click="loadOperations">
            刷新记录
          </button>
        </div>
      </div>

      <p v-if="operations.length === 0" class="hint">还没有备份或恢复操作记录。</p>
      <table v-else class="table">
        <thead>
          <tr>
            <th>时间</th>
            <th>操作</th>
            <th>触发</th>
            <th>备份</th>
            <th>状态</th>
            <th>摘要</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(record, index) in operations" :key="`${record.timestamp ?? ''}-${index}`">
            <td>{{ formatTime(record.timestamp) }}</td>
            <td>{{ operationLabel(record.operation) }}</td>
            <td>{{ triggerLabel(record.trigger) }}</td>
            <td class="cell-mono">{{ record.backup_name || "—" }}</td>
            <td>
              <span class="badge" :class="operationClass(record.status)">
                {{ record.status === "success" ? "成功" : "失败" }}
              </span>
            </td>
            <td>
              <div>{{ record.message || "—" }}</div>
              <div v-if="record.error" class="cell-sub cell-sub--error">{{ record.error }}</div>
            </td>
          </tr>
        </tbody>
      </table>
    </section>

    <AppModal :open="verification !== null" title="备份校验结果" @close="verification = null">
      <template v-if="verification">
        <dl class="meta-row">
          <div>
            <dt>备份文件</dt>
            <dd class="cell-mono">{{ verification.name }}</dd>
          </div>
          <div>
            <dt>格式版本</dt>
            <dd>{{ verification.format_version }}</dd>
          </div>
          <div>
            <dt>迁移版本</dt>
            <dd class="cell-mono">{{ verification.database_revision || "—" }}</dd>
          </div>
          <div>
            <dt>文件数 / 解压后大小</dt>
            <dd>{{ verification.file_count }} / {{ formatBytes(verification.total_bytes) }}</dd>
          </div>
          <div>
            <dt>加密字段</dt>
            <dd>{{ verification.encrypted_field_count }}</dd>
          </div>
          <div>
            <dt>已实际尝试解密</dt>
            <dd>{{ verification.encryption_verified ? "是" : "否" }}</dd>
          </div>
          <div>
            <dt>备份密钥指纹</dt>
            <dd class="cell-mono">{{ verification.key_fingerprint || "—" }}</dd>
          </div>
          <div>
            <dt>当前密钥指纹</dt>
            <dd class="cell-mono">{{ verification.current_key_fingerprint || "—" }}</dd>
          </div>
        </dl>
        <p class="badge badge--ok">校验通过</p>
        <div v-if="verification.warnings.length" class="alert alert--warning">
          <div v-for="warning in verification.warnings" :key="warning">{{ warning }}</div>
        </div>
      </template>

      <template #footer>
        <button class="button button--ghost" type="button" @click="verification = null">关闭</button>
      </template>
    </AppModal>

    <AppModal :open="deleteTarget !== null" title="删除备份" @close="deleteTarget = null">
      <p v-if="deleteTarget">
        确认删除 <span class="cell-mono">{{ deleteTarget.name }}</span> 及其清单文件？
        该操作只删除备份目录内的这一份备份，不影响当前数据库。
      </p>
      <p v-if="actionError" class="alert alert--error">{{ actionError }}</p>

      <template #footer>
        <button class="button button--ghost" type="button" @click="deleteTarget = null">取消</button>
        <button class="button button--danger" type="button" :disabled="busyAction === 'delete'" @click="handleDelete">
          {{ busyAction === "delete" ? "删除中…" : "确认删除" }}
        </button>
      </template>
    </AppModal>

    <AppModal :open="restoreTarget !== null" title="恢复备份" @close="closeRestore">
      <template v-if="restoreTarget">
        <p class="alert alert--warning">
          恢复会用备份中的数据库与配置目录替换当前数据，并且会进入维护模式：
          期间管理接口返回 503、订阅自动刷新会暂停。恢复失败时会自动回滚，
          但请仍然先确认备份内容。
        </p>

        <dl class="meta-row">
          <div>
            <dt>备份文件</dt>
            <dd class="cell-mono">{{ restoreTarget.name }}</dd>
          </div>
          <div>
            <dt>创建时间</dt>
            <dd>{{ formatTime(restoreTarget.created_at) }}</dd>
          </div>
          <div>
            <dt>迁移版本</dt>
            <dd class="cell-mono">{{ restoreTarget.database_revision || "—" }}</dd>
          </div>
          <div>
            <dt>敏感数据</dt>
            <dd>{{ restoreTarget.contains_plaintext_credentials ? "可能含明文节点凭据" : "仅密文与元数据" }}</dd>
          </div>
        </dl>

        <label class="field field--checkbox">
          <input v-model="restoreForm.acknowledge" type="checkbox" />
          <span>我确认要用这份备份替换当前的数据库与生成配置</span>
        </label>

        <label class="field">
          <span class="field-label">恢复原因（可选，写入审计日志）</span>
          <input v-model="restoreForm.reason" class="input" type="text" maxlength="200" />
        </label>

        <p class="form-section-hint">
          恢复前会自动创建一份“还原前备份”（可在服务端关闭），用于回滚与事后追溯。
          恢复完成后会校验 SQLite 完整性、迁移版本与加密字段可解密性，只有全部通过才会报告成功。
        </p>

        <p v-if="restoreError" class="alert alert--error">{{ restoreError }}</p>

        <div v-if="restoreResult" class="alert alert--warning">
          <div>恢复完成：{{ restoreResult.message }}</div>
          <div>
            节点 {{ restoreResult.node_count }} 个，订阅 {{ restoreResult.subscription_count }} 个
            {{ restoreResult.schema_upgraded ? "（已对恢复后的数据库执行迁移升级）" : "" }}
          </div>
          <div v-if="restoreResult.pre_restore_backup">
            还原前备份：<span class="cell-mono">{{ restoreResult.pre_restore_backup }}</span>
          </div>
          <div v-for="warning in restoreResult.warnings" :key="warning">{{ warning }}</div>
        </div>
      </template>

      <template #footer>
        <button class="button button--ghost" type="button" @click="closeRestore">
          {{ restoreResult ? "关闭" : "取消" }}
        </button>
        <button
          v-if="!restoreResult"
          class="button button--danger"
          type="button"
          :disabled="!restoreForm.acknowledge || restoring"
          @click="confirmRestore"
        >
          {{ restoring ? "恢复中…" : "执行恢复" }}
        </button>
      </template>
    </AppModal>
  </div>
</template>
