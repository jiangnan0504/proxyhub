<script setup lang="ts">
import { computed, onMounted, ref } from "vue";

import { describeError } from "@/api/client";
import {
  downloadConfigBlob,
  fetchConfigProfile,
  fetchCurrentConfig,
  fetchOutputToken,
  generateConfig,
  previewConfig,
  resetConfigProfile,
  rotateOutputToken,
  saveConfigProfile,
  validateCurrentConfig,
  type ConfigCurrent,
  type ConfigOutputToken,
  type ConfigProfile,
  type ConfigProfileOptions,
  type ConfigProfilePreset,
  type ConfigValidation,
  type DirectRuleSettings,
  type DirectRuleType,
  type ProxyGroupSettings,
} from "@/api/config";

const current = ref<ConfigCurrent | null>(null);
const outputToken = ref<ConfigOutputToken | null>(null);
const validation = ref<ConfigValidation | null>(null);
const yamlText = ref("");
const warnings = ref<string[]>([]);
const yamlSource = ref<"none" | "current" | "preview">("none");

const loading = ref(false);
const busyAction = ref("");
const errorMessage = ref("");
const successMessage = ref("");
const copied = ref(false);

const profileOptions = ref<ConfigProfileOptions | null>(null);
const profileDraft = ref<ConfigProfile | null>(null);
const dnsNameserversText = ref("");
const dnsFallbackText = ref("");
const dnsCnNameserversText = ref("");
const dnsForeignNameserversText = ref("");
const dnsDefaultNameserversText = ref("");
const dnsProxyServerNameserversText = ref("");
const rulesText = ref("");

type ConfigSection = "basics" | "dns" | "groups" | "direct" | "rules";

const activeSection = ref<ConfigSection>("basics");
const expandedGroupIndexes = ref<number[]>([0]);
const detailsExpanded = ref(false);

const groupIconOptions = [
  { value: "🚀", label: "🚀 火箭" },
  { value: "♻️", label: "♻️ 循环" },
  { value: "🐟", label: "🐟 鱼" },
  { value: "🌐", label: "🌐 地球" },
  { value: "⚡", label: "⚡ 闪电" },
  { value: "🛡️", label: "🛡️ 盾牌" },
  { value: "🎯", label: "🎯 靶心" },
  { value: "🔥", label: "🔥 火焰" },
  { value: "🚄", label: "🚄 高铁" },
  { value: "✈️", label: "✈️ 飞机" },
  { value: "📡", label: "📡 卫星天线" },
  { value: "🧭", label: "🧭 指南针" },
  { value: "🔒", label: "🔒 锁" },
  { value: "💠", label: "💠 菱形" },
] as const;

const subscriptionUrl = computed(() => {
  if (!outputToken.value) {
    return "";
  }
  return `${window.location.origin}${outputToken.value.subscription_path}`;
});

const yamlTitle = computed(() => {
  if (yamlSource.value === "preview") return "预览结果（尚未保存）";
  if (yamlSource.value === "current") return "当前已保存的配置";
  return "配置内容";
});

const sectionTabs = computed<Array<{ key: ConfigSection; label: string; hint: string; count?: string }>>(() => {
  const profile = profileDraft.value;
  return [
    { key: "basics", label: "基础参数", hint: "端口、模式与 TUN" },
    {
      key: "dns",
      label: "DNS",
      hint: "普通 DNS 与防泄漏分流",
      count: profile?.dns_enable ? (profile.dns_split_enabled ? "已分流" : "已启用") : "关闭",
    },
    { key: "groups", label: "代理组", hint: "分组、筛选与测速", count: `${profile?.groups.length ?? 0} 组` },
    {
      key: "direct",
      label: "直连规则",
      hint: "局域网与固定直连目标",
      count: `${profile?.direct_rules.length ?? 0} 条`,
    },
    { key: "rules", label: "普通规则", hint: "分流顺序与最终 MATCH", count: `${parseLines(rulesText.value).length} 条` },
  ];
});

const profileDirty = computed(() => {
  if (!profileOptions.value || !profileDraft.value) {
    return false;
  }
  return JSON.stringify(composeDraft()) !== JSON.stringify(profileOptions.value.profile);
});

function resetMessages(): void {
  errorMessage.value = "";
  successMessage.value = "";
  copied.value = false;
}

/** 拉取"当前配置 + 订阅令牌"，不修改提示信息。 */
async function fetchState(): Promise<void> {
  const [stored, token] = await Promise.all([fetchCurrentConfig(), fetchOutputToken()]);
  current.value = stored;
  outputToken.value = token;
  if (stored.exists && stored.yaml_text) {
    yamlText.value = stored.yaml_text;
    yamlSource.value = "current";
  } else {
    yamlText.value = "";
    yamlSource.value = "none";
  }
}

function cloneProfile(profile: ConfigProfile): ConfigProfile {
  return JSON.parse(JSON.stringify(profile)) as ConfigProfile;
}

function parseLines(value: string): string[] {
  return value
    .split(/\r?\n/)
    .map((item) => item.trim())
    .filter(Boolean);
}

const directRuleTypeOptions: ReadonlyArray<{
  value: DirectRuleType;
  label: string;
  placeholder: string;
}> = [
  { value: "DOMAIN-SUFFIX", label: "域名后缀（DOMAIN-SUFFIX）", placeholder: "example.com" },
  { value: "DOMAIN", label: "精确域名（DOMAIN）", placeholder: "nas.example.com" },
  { value: "DOMAIN-KEYWORD", label: "域名关键字（DOMAIN-KEYWORD）", placeholder: "example" },
  { value: "IP-CIDR", label: "IPv4 网段（IP-CIDR）", placeholder: "192.168.1.0/24" },
  { value: "IP-CIDR6", label: "IPv6 网段（IP-CIDR6）", placeholder: "2001:db8::/32" },
  { value: "PROCESS-NAME", label: "进程名（PROCESS-NAME）", placeholder: "Google Chrome" },
  { value: "GEOIP", label: "GeoIP 代码（GEOIP）", placeholder: "CN" },
] as const;

const noResolveDirectRuleTypes = new Set<DirectRuleType>(["IP-CIDR", "IP-CIDR6", "GEOIP"]);

function createDirectRule(): DirectRuleSettings {
  return { type: "DOMAIN-SUFFIX", value: "", no_resolve: false };
}

function directRulePlaceholder(type: DirectRuleType): string {
  return directRuleTypeOptions.find((option) => option.value === type)?.placeholder ?? "";
}

function directRuleSupportsNoResolve(type: DirectRuleType): boolean {
  return noResolveDirectRuleTypes.has(type);
}

function directRulePreview(rule: DirectRuleSettings): string {
  const value = rule.value.trim() || "…";
  return `${rule.type},${value},DIRECT${rule.no_resolve ? ",no-resolve" : ""}`;
}

function handleDirectRuleTypeChange(rule: DirectRuleSettings): void {
  if (!directRuleSupportsNoResolve(rule.type)) {
    rule.no_resolve = false;
  }
}

function addDirectRule(): void {
  if (!profileDraft.value) {
    return;
  }
  resetMessages();
  if (profileDraft.value.direct_rules.length >= 200) {
    errorMessage.value = "自定义直连规则最多 200 条。";
    return;
  }
  profileDraft.value.direct_rules.push(createDirectRule());
}

function removeDirectRule(index: number): void {
  profileDraft.value?.direct_rules.splice(index, 1);
}

function moveDirectRule(index: number, offset: number): void {
  if (!profileDraft.value) {
    return;
  }
  const target = index + offset;
  if (target < 0 || target >= profileDraft.value.direct_rules.length) {
    return;
  }
  const rules = profileDraft.value.direct_rules;
  [rules[index], rules[target]] = [rules[target], rules[index]];
}

function validateDirectRules(): boolean {
  const rules = profileDraft.value?.direct_rules ?? [];
  const seen = new Set<string>();
  for (const [index, rule] of rules.entries()) {
    const value = rule.value.trim();
    if (!value) {
      errorMessage.value = `第 ${index + 1} 条自定义直连规则缺少内容。`;
      return false;
    }
    if (/[,\r\n]/.test(value)) {
      errorMessage.value = `第 ${index + 1} 条自定义直连规则不能包含逗号或换行。`;
      return false;
    }
    const key = `${rule.type}:${value.toLowerCase()}`;
    if (seen.has(key)) {
      errorMessage.value = `第 ${index + 1} 条自定义直连规则与前面的规则重复。`;
      return false;
    }
    seen.add(key);
  }
  return true;
}

type ServiceRuleTemplate = "youtube" | "ai";

function serviceRuleTemplateLines(template: ServiceRuleTemplate, target: string): string[] {
  if (template === "youtube") {
    return [
      `DOMAIN-SUFFIX,youtube.com,${target}`,
      `DOMAIN-SUFFIX,youtu.be,${target}`,
      `DOMAIN-SUFFIX,youtube-nocookie.com,${target}`,
      `DOMAIN-SUFFIX,googlevideo.com,${target}`,
      `DOMAIN-SUFFIX,ytimg.com,${target}`,
      `DOMAIN-SUFFIX,ggpht.com,${target}`,
      `DOMAIN-SUFFIX,youtubei.googleapis.com,${target}`,
      `DOMAIN-KEYWORD,youtube,${target}`,
    ];
  }
  return [
    `DOMAIN-SUFFIX,chatgpt.com,${target}`,
    `DOMAIN-SUFFIX,openai.com,${target}`,
    `DOMAIN-SUFFIX,oaistatic.com,${target}`,
    `DOMAIN-SUFFIX,oaiusercontent.com,${target}`,
    `DOMAIN-SUFFIX,chat.com,${target}`,
    `DOMAIN-KEYWORD,openai,${target}`,
    `DOMAIN-SUFFIX,claude.ai,${target}`,
    `DOMAIN-SUFFIX,claude.com,${target}`,
    `DOMAIN-SUFFIX,anthropic.com,${target}`,
    `DOMAIN-SUFFIX,gemini.google.com,${target}`,
    `DOMAIN-SUFFIX,aistudio.google.com,${target}`,
    `DOMAIN-SUFFIX,generativelanguage.googleapis.com,${target}`,
    `DOMAIN-SUFFIX,deepmind.google,${target}`,
    `DOMAIN-SUFFIX,copilot.microsoft.com,${target}`,
    `DOMAIN-SUFFIX,copilot.cloud.microsoft,${target}`,
    `DOMAIN-SUFFIX,edgeservices.bing.com,${target}`,
    `DOMAIN-SUFFIX,perplexity.ai,${target}`,
    `DOMAIN-SUFFIX,x.ai,${target}`,
    `DOMAIN-SUFFIX,grok.com,${target}`,
    `DOMAIN-SUFFIX,mistral.ai,${target}`,
    `DOMAIN-SUFFIX,midjourney.com,${target}`,
    `DOMAIN-SUFFIX,huggingface.co,${target}`,
    `DOMAIN-SUFFIX,poe.com,${target}`,
    `DOMAIN-SUFFIX,character.ai,${target}`,
    `DOMAIN-SUFFIX,suno.com,${target}`,
    `DOMAIN-SUFFIX,runwayml.com,${target}`,
    `DOMAIN-SUFFIX,lumalabs.ai,${target}`,
    `DOMAIN-SUFFIX,elevenlabs.io,${target}`,
    `DOMAIN-SUFFIX,openrouter.ai,${target}`,
    `DOMAIN-SUFFIX,cohere.com,${target}`,
    `DOMAIN-SUFFIX,stability.ai,${target}`,
    `DOMAIN-SUFFIX,cursor.com,${target}`,
    `DOMAIN-SUFFIX,cursor.sh,${target}`,
    `DOMAIN-SUFFIX,githubcopilot.com,${target}`,
  ];
}

function rulePrefix(line: string): string {
  const parts = line.split(",");
  if (parts.length < 2) {
    return line.trim().toLowerCase();
  }
  return `${parts[0].trim().toLowerCase()},${parts[1].trim().toLowerCase()},`;
}

function insertServiceRules(group: ProxyGroupSettings, template: ServiceRuleTemplate): void {
  resetMessages();
  const target = group.name.trim();
  if (!target) {
    errorMessage.value = "请先填写代理组名称。";
    return;
  }

  const templateRules = serviceRuleTemplateLines(template, target);
  const prefixes = templateRules.map(rulePrefix);

  const lines = parseLines(rulesText.value).filter((line) => {
    const normalized = line.toLowerCase();
    return !prefixes.some((prefix) => normalized.startsWith(prefix));
  });

  let matchIndex = -1;
  lines.forEach((line, index) => {
    if (line.trim().toUpperCase().startsWith("MATCH,")) {
      matchIndex = index;
    }
  });

  if (matchIndex >= 0) {
    lines.splice(matchIndex, 0, ...templateRules);
  } else {
    lines.push(...templateRules);
  }

  rulesText.value = lines.join("\n");
  const label = template === "youtube" ? "YouTube" : "国外常用 AI";
  successMessage.value = `已为代理组「${target}」插入 ${templateRules.length} 条${label}规则。`;
  if (matchIndex < 0) {
    successMessage.value += " 当前规则缺少最终的 MATCH，请补充后再保存。";
  }
}

function handleGroupTemplateInsert(group: ProxyGroupSettings, event: Event): void {
  const select = event.target as HTMLSelectElement;
  const template = select.value as ServiceRuleTemplate | "";
  select.value = "";
  if (template) {
    insertServiceRules(group, template);
  }
}

function handleDnsEnableChange(event: Event): void {
  const target = event.target as HTMLInputElement;
  if (!target.checked && profileDraft.value) {
    profileDraft.value.dns_split_enabled = false;
  }
}

function applyProfile(profile: ConfigProfile): void {
  const draft = cloneProfile(profile);
  // 兼容尚未升级的后端：旧策略没有 direct_rules 字段时按空列表处理。
  if (!Array.isArray(draft.direct_rules)) {
    draft.direct_rules = [];
  }
  profileDraft.value = draft;
  expandedGroupIndexes.value = [0];
  dnsNameserversText.value = profile.dns_nameservers.join("\n");
  dnsFallbackText.value = profile.dns_fallback.join("\n");
  dnsCnNameserversText.value = profile.dns_cn_nameservers.join("\n");
  dnsForeignNameserversText.value = profile.dns_foreign_nameservers.join("\n");
  dnsDefaultNameserversText.value = profile.dns_default_nameservers.join("\n");
  dnsProxyServerNameserversText.value = profile.dns_proxy_server_nameservers.join("\n");
  rulesText.value = profile.rules.join("\n");
}

function composeDraft(): ConfigProfile | null {
  if (!profileDraft.value) {
    return null;
  }
  const profile = cloneProfile(profileDraft.value);
  profile.dns_nameservers = parseLines(dnsNameserversText.value);
  profile.dns_fallback = parseLines(dnsFallbackText.value);
  profile.dns_cn_nameservers = parseLines(dnsCnNameserversText.value);
  profile.dns_foreign_nameservers = parseLines(dnsForeignNameserversText.value);
  profile.dns_default_nameservers = parseLines(dnsDefaultNameserversText.value);
  profile.dns_proxy_server_nameservers = parseLines(dnsProxyServerNameserversText.value);
  profile.rules = parseLines(rulesText.value);
  return profile;
}

async function loadProfileOptions(): Promise<void> {
  const options = await fetchConfigProfile();
  profileOptions.value = options;
  applyProfile(options.profile);
}

async function loadPage(): Promise<void> {
  loading.value = true;
  resetMessages();
  warnings.value = [];
  try {
    await Promise.all([fetchState(), loadProfileOptions()]);
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    loading.value = false;
  }
}

function groupNamesExcept(currentName: string): string[] {
  return (profileDraft.value?.groups ?? [])
    .map((group) => group.name)
    .filter((name) => name && name !== currentName);
}

function groupContainsDirect(name: string, seen = new Set<string>()): boolean {
  if (!profileDraft.value || seen.has(name)) {
    return false;
  }
  seen.add(name);
  const group = profileDraft.value.groups.find((item) => item.name === name);
  if (!group) {
    return false;
  }
  if (group.include_direct) {
    return true;
  }
  return group.include_groups.some((ref) => groupContainsDirect(ref, seen));
}

function createGroup(name: string): ProxyGroupSettings {
  return {
    name,
    type: "select",
    candidates: "all",
    node_filter: { protocol: null, subscription: null, name_contains: null },
    include_groups: [],
    include_direct: false,
    url: "http://www.gstatic.com/generate_204",
    interval: 300,
    tolerance: 50,
  };
}

function groupIcon(name: string): string {
  return groupIconOptions.find((option) => name.startsWith(option.value))?.value ?? "";
}

function stripGroupIcon(name: string): string {
  for (const option of groupIconOptions) {
    if (name.startsWith(option.value)) {
      return name.slice(option.value.length).trimStart();
    }
  }
  return name.trim();
}

function renameGroupTo(
  group: ProxyGroupSettings,
  rawName: string,
): boolean {
  if (!profileDraft.value) {
    return false;
  }
  const oldName = group.name.trim();
  const newName = rawName.trim();
  if (!newName) {
    errorMessage.value = "代理组名称不能为空。";
    return false;
  }
  if (newName !== oldName && profileDraft.value.groups.some((item) => item !== group && item.name === newName)) {
    errorMessage.value = `代理组名称已存在：${newName}`;
    return false;
  }
  if (newName === oldName) {
    return true;
  }

  group.name = newName;
  for (const item of profileDraft.value.groups) {
    item.include_groups = item.include_groups.map((name) => (name === oldName ? newName : name));
  }
  if (profileDraft.value.dns_foreign_proxy_group === oldName) {
    profileDraft.value.dns_foreign_proxy_group = newName;
  }
  rulesText.value = rulesText.value
    .split(/\r?\n/)
    .map((line) =>
      line
        .split(",")
        .map((part) => (part.trim() === oldName ? newName : part))
        .join(","),
    )
    .join("\n");
  return true;
}

function handleGroupNameChange(group: ProxyGroupSettings, event: Event): void {
  const target = event.target as HTMLInputElement;
  if (!renameGroupTo(group, target.value)) {
    target.value = group.name;
  }
}

function handleGroupIconChange(group: ProxyGroupSettings, index: number, event: Event): void {
  const target = event.target as HTMLSelectElement;
  const base = stripGroupIcon(group.name) || `代理组 ${index + 1}`;
  if (!renameGroupTo(group, target.value ? `${target.value} ${base}` : base)) {
    target.value = groupIcon(group.name);
  }
}

function addGroup(): void {
  if (!profileDraft.value) {
    return;
  }
  const names = new Set(profileDraft.value.groups.map((group) => group.name));
  let index = profileDraft.value.groups.length + 1;
  let name = `🌐 代理组 ${index}`;
  while (names.has(name)) {
    index += 1;
    name = `🌐 代理组 ${index}`;
  }
  profileDraft.value.groups.push(createGroup(name));
  const newIndex = profileDraft.value.groups.length - 1;
  if (!expandedGroupIndexes.value.includes(newIndex)) {
    expandedGroupIndexes.value = [...expandedGroupIndexes.value, newIndex].sort((left, right) => left - right);
  }
}

function removeGroup(index: number): void {
  if (!profileDraft.value) {
    return;
  }
  if (profileDraft.value.groups.length <= 1) {
    errorMessage.value = "至少需要保留一个代理组。";
    return;
  }
  const [removed] = profileDraft.value.groups.splice(index, 1);
  expandedGroupIndexes.value = expandedGroupIndexes.value
    .filter((item) => item !== index)
    .map((item) => (item > index ? item - 1 : item));
  for (const group of profileDraft.value.groups) {
    group.include_groups = group.include_groups.filter((name) => name !== removed.name);
  }
  if (profileDraft.value.dns_foreign_proxy_group === removed.name) {
    profileDraft.value.dns_foreign_proxy_group = "";
  }
}

function moveGroup(index: number, offset: number): void {
  if (!profileDraft.value) {
    return;
  }
  const target = index + offset;
  if (target < 0 || target >= profileDraft.value.groups.length) {
    return;
  }
  const groups = profileDraft.value.groups;
  [groups[index], groups[target]] = [groups[target], groups[index]];
  const expanded = new Set(expandedGroupIndexes.value);
  const indexExpanded = expanded.has(index);
  const targetExpanded = expanded.has(target);
  expanded.delete(index);
  expanded.delete(target);
  if (indexExpanded) {
    expanded.add(target);
  }
  if (targetExpanded) {
    expanded.add(index);
  }
  expandedGroupIndexes.value = [...expanded].sort((left, right) => left - right);
}

function applyPreset(preset: ConfigProfilePreset): void {
  if (profileDirty.value && !window.confirm("应用模板会覆盖当前未保存的策略修改，继续吗？")) {
    return;
  }
  applyProfile(preset.profile);
  successMessage.value = `已载入模板「${preset.name}」，点击“保存并生成配置”后长期生效。`;
}

async function handleReloadProfile(): Promise<void> {
  if (profileDirty.value && !window.confirm("重新载入会丢弃尚未保存的策略修改，继续吗？")) {
    return;
  }
  busyAction.value = "reload-profile";
  resetMessages();
  try {
    await loadProfileOptions();
    successMessage.value = "已重新载入上次保存的策略。";
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busyAction.value = "";
  }
}

async function handleSaveProfile(): Promise<void> {
  resetMessages();
  if (!validateDirectRules()) {
    return;
  }
  const profile = composeDraft();
  if (!profile) {
    return;
  }
  busyAction.value = "save-profile";
  try {
    const options = await saveConfigProfile(profile);
    profileOptions.value = options;
    applyProfile(options.profile);
    try {
      const result = await generateConfig(options.profile);
      await fetchState();
      warnings.value = result.warnings;
      validation.value = null;
      successMessage.value = `策略已保存并重新生成配置：${result.node_count} 个节点，校验和 ${result.checksum.slice(0, 12)}。`;
    } catch (error) {
      errorMessage.value = `策略已保存，但配置生成失败：${describeError(error)}。磁盘上仍保留上一份可用配置。`;
    }
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busyAction.value = "";
  }
}

async function handleResetProfile(): Promise<void> {
  if (!window.confirm("恢复默认策略会删除当前保存的自定义策略，继续吗？")) {
    return;
  }
  busyAction.value = "reset-profile";
  resetMessages();
  try {
    const options = await resetConfigProfile();
    profileOptions.value = options;
    applyProfile(options.profile);
    successMessage.value = "已恢复默认生成策略。";
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busyAction.value = "";
  }
}

async function loadCurrent(): Promise<void> {
  loading.value = true;
  resetMessages();
  warnings.value = [];
  try {
    await fetchState();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    loading.value = false;
  }
}

async function handlePreview(): Promise<void> {
  resetMessages();
  if (!validateDirectRules()) {
    return;
  }
  const profile = composeDraft();
  if (!profile) {
    return;
  }
  busyAction.value = "preview";
  try {
    const result = await previewConfig(profile);
    yamlText.value = result.yaml_text;
    warnings.value = result.warnings;
    yamlSource.value = "preview";
    validation.value = null;
    successMessage.value = `按当前策略草稿预览成功：将生成 ${result.node_count} 个节点，未写入磁盘。`;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busyAction.value = "";
  }
}

async function handleValidate(): Promise<void> {
  busyAction.value = "validate";
  resetMessages();
  try {
    validation.value = await validateCurrentConfig();
    if (validation.value.valid) {
      successMessage.value = `当前配置校验通过（${validation.value.node_count} 个节点）。`;
    }
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busyAction.value = "";
  }
}

async function handleDownload(): Promise<void> {
  busyAction.value = "download";
  resetMessages();
  try {
    const blob = await downloadConfigBlob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "mihomo.yaml";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
    successMessage.value = "已开始下载 mihomo.yaml。";
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busyAction.value = "";
  }
}

async function handleRotate(): Promise<void> {
  busyAction.value = "rotate";
  resetMessages();
  try {
    outputToken.value = await rotateOutputToken();
    successMessage.value = "订阅令牌已重置，使用旧令牌的链接立即失效。";
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busyAction.value = "";
  }
}

async function copySubscriptionUrl(): Promise<void> {
  if (!subscriptionUrl.value) {
    return;
  }
  try {
    await navigator.clipboard.writeText(subscriptionUrl.value);
    copied.value = true;
  } catch {
    errorMessage.value = "浏览器拒绝了剪贴板访问，请手动复制。";
  }
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString("zh-CN") : "—";
}

function formatSize(bytes: number | null): string {
  if (!bytes) {
    return "—";
  }
  return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1)} KB`;
}

function isGroupExpanded(index: number): boolean {
  return expandedGroupIndexes.value.includes(index);
}

function toggleGroup(index: number): void {
  expandedGroupIndexes.value = isGroupExpanded(index)
    ? expandedGroupIndexes.value.filter((item) => item !== index)
    : [...expandedGroupIndexes.value, index].sort((left, right) => left - right);
}

function groupTypeLabel(group: ProxyGroupSettings): string {
  const labels: Record<string, string> = {
    select: "手动选择",
    "url-test": "自动测速",
    fallback: "故障切换",
  };
  return labels[group.type] ?? group.type;
}

function groupSourceLabel(group: ProxyGroupSettings): string {
  if (group.candidates === "all") {
    return "全部节点";
  }
  if (group.candidates === "filtered") {
    return "条件筛选";
  }
  return "不自动加入节点";
}

function groupMembershipSummary(group: ProxyGroupSettings): string {
  const parts = [groupTypeLabel(group), groupSourceLabel(group)];
  if (group.include_direct) {
    parts.push("含 DIRECT");
  }
  if (group.include_groups.length > 0) {
    parts.push(`引用 ${group.include_groups.length} 组`);
  }
  return parts.join(" · ");
}

onMounted(loadPage);
</script>

<template>
  <div class="page config-page">
    <div class="config-actionbar">
      <div class="actionbar-main">
        <div class="actionbar-status">
          <span class="actionbar-label">当前配置</span>
          <span class="badge" :class="current?.exists ? 'badge--ok' : 'badge--pending'">
            {{ current?.exists ? "已生成" : "尚未生成" }}
          </span>
          <span v-if="profileDirty" class="badge badge--pending">有未保存修改</span>
          <span class="actionbar-meta">{{ current?.exists ? `${current.node_count} 个节点` : "暂无配置" }}</span>
          <span class="actionbar-meta">{{ formatDate(current?.generated_at ?? null) }}</span>
        </div>
        <div class="actionbar-actions">
          <button class="button button--ghost" type="button" :disabled="busyAction !== ''" @click="handlePreview">
            {{ busyAction === "preview" ? "预览中…" : "预览草稿" }}
          </button>
          <button class="button" type="button" :disabled="busyAction !== '' || !profileDraft" @click="handleSaveProfile">
            {{ busyAction === "save-profile" ? "保存并生成中…" : "保存并生成" }}
          </button>
          <button class="button button--ghost" type="button" :disabled="busyAction !== ''" @click="handleValidate">
            {{ busyAction === "validate" ? "校验中…" : "校验" }}
          </button>
          <button
            class="button button--ghost"
            type="button"
            :disabled="busyAction !== '' || !current?.exists"
            @click="handleDownload"
          >
            {{ busyAction === "download" ? "下载中…" : "下载" }}
          </button>
          <button class="button button--ghost button--small" type="button" :disabled="loading" @click="loadCurrent">
            {{ loading ? "刷新中…" : "刷新状态" }}
          </button>
          <button class="button button--ghost button--small" type="button" @click="detailsExpanded = !detailsExpanded">
            {{ detailsExpanded ? "收起详情" : "详情" }}
          </button>
        </div>
      </div>
      <div v-if="detailsExpanded" class="config-detail-panel">
        <div><span>文件大小</span><strong>{{ current?.exists ? formatSize(current.size_bytes) : "—" }}</strong></div>
        <div><span>SHA-256</span><strong class="detail-mono">{{ current?.checksum?.slice(0, 32) ?? "—" }}</strong></div>
        <div><span>最近生成</span><strong>{{ formatDate(current?.generated_at ?? null) }}</strong></div>
        <div><span>配置写入</span><strong>失败时保留上一份可用配置</strong></div>
      </div>
    </div>

    <p v-if="errorMessage" class="alert alert--error">{{ errorMessage }}</p>
    <p v-if="successMessage" class="alert">{{ successMessage }}</p>

    <div class="config-layout">
      <section class="card config-editor">
        <div class="config-editor-header">
          <div>
            <h2 class="card-title">生成策略</h2>
            <p class="card-text">
              模板、参数、代理组与规则只保存在本实例数据库中，不包含节点 UUID、密码或订阅令牌。
              保存时会先写入策略，再立即生成配置；生成失败不会覆盖上一份可用配置。
            </p>
          </div>
          <div class="card-actions">
            <button
              class="button button--ghost button--small"
              type="button"
              :disabled="busyAction !== '' || !profileDraft"
              @click="handleReloadProfile"
            >
              {{ busyAction === "reload-profile" ? "载入中…" : "重新载入" }}
            </button>
            <button
              class="button button--danger button--small"
              type="button"
              :disabled="busyAction !== ''"
              @click="handleResetProfile"
            >
              {{ busyAction === "reset-profile" ? "恢复中…" : "恢复默认" }}
            </button>
          </div>
        </div>

        <div v-if="profileOptions" class="template-strip">
          <span class="template-label">配置模板</span>
          <button
            v-for="preset in profileOptions.presets"
            :key="preset.key"
            class="button button--small button--ghost"
            type="button"
            :title="preset.description"
            :disabled="busyAction !== ''"
            @click="applyPreset(preset)"
          >
            {{ preset.name }}
          </button>
          <span class="template-meta">
            可选节点 {{ profileOptions.enabled_nodes }} / {{ profileOptions.total_nodes }} · 订阅
            {{ profileOptions.subscriptions.length }} 个
          </span>
        </div>

        <nav class="config-tabs" aria-label="配置分区">
          <button
            v-for="tab in sectionTabs"
            :key="tab.key"
            class="config-tab"
            :class="{ 'config-tab--active': activeSection === tab.key }"
            type="button"
            @click="activeSection = tab.key"
          >
            <span class="tab-label">{{ tab.label }}</span>
            <span class="tab-hint">{{ tab.hint }}</span>
            <span v-if="tab.count" class="tab-count">{{ tab.count }}</span>
          </button>
        </nav>

        <template v-if="profileDraft">
          <section v-show="activeSection === 'basics'" class="config-pane">
            <div class="pane-heading">
              <div>
                <h3 class="pane-title">基础参数</h3>
                <p class="form-section-hint">设置代理端口、运行模式和 TUN。TUN 仅写入配置，不会自动接管系统。</p>
              </div>
            </div>
        <div class="form-grid">
          <label class="field">
            <span class="field-label">混合代理端口（mixed-port）</span>
            <input v-model.number="profileDraft.mixed_port" class="input" type="number" min="1024" max="65535" />
          </label>
          <label class="field">
            <span class="field-label">运行模式</span>
            <select v-model="profileDraft.mode" class="input">
              <option value="rule">rule（按规则分流）</option>
              <option value="global">global（全局代理）</option>
              <option value="direct">direct（全部直连）</option>
            </select>
          </label>
          <label class="field field--wide">
            <span class="field-label">enhanced-mode</span>
            <select
              v-model="profileDraft.enhanced_mode"
              class="input"
              :disabled="!profileDraft.dns_enable"
            >
              <option value="fake-ip">fake-ip</option>
              <option value="redir-host">redir-host</option>
            </select>
          </label>
          <label class="field">
            <span class="field-label">日志级别</span>
            <select v-model="profileDraft.log_level" class="input">
              <option value="silent">silent</option>
              <option value="error">error</option>
              <option value="warning">warning</option>
              <option value="info">info</option>
              <option value="debug">debug</option>
            </select>
          </label>
          <label class="field field--checkbox">
            <input v-model="profileDraft.allow_lan" type="checkbox" />
            <span>允许局域网连接（allow-lan，默认关闭）</span>
          </label>
          <label class="field field--checkbox">
            <input v-model="profileDraft.auto_regenerate_on_refresh" type="checkbox" />
            <span>订阅刷新成功后自动重新生成配置（默认关闭）</span>
          </label>
          <label class="field field--checkbox">
            <input v-model="profileDraft.ipv6" type="checkbox" />
            <span>启用 IPv6（ipv6）</span>
          </label>
          <label class="field field--checkbox">
            <input v-model="profileDraft.dns_enable" type="checkbox" @change="handleDnsEnableChange" />
            <span>生成 DNS 配置</span>
          </label>
          <label class="field field--checkbox">
            <input v-model="profileDraft.tun_enabled" type="checkbox" />
            <span>生成 TUN 配置（不会自动接管系统）</span>
          </label>
          <label class="field">
            <span class="field-label">TUN 栈</span>
            <select v-model="profileDraft.tun_stack" class="input" :disabled="!profileDraft.tun_enabled">
              <option value="mixed">mixed</option>
              <option value="system">system</option>
              <option value="gvisor">gvisor</option>
            </select>
          </label>
        </div>
        <p class="form-section-hint">
          自动重新生成只在刷新成功且产生节点时执行；刷新失败、有效空订阅或生成失败时，
          磁盘上的上一份可用配置保持不变。自动生成与手动生成共用同一把互斥锁。
        </p>
          </section>

          <section v-show="activeSection === 'dns'" class="config-pane">
            <div class="pane-heading">
              <div>
                <h3 class="pane-title">DNS</h3>
                <p class="form-section-hint">配置 DNS 防泄漏分流。国外 DNS 必须使用 IP 形式的 DoH/TLS 地址。</p>
              </div>
            </div>
        <label class="field field--checkbox">
          <input v-model="profileDraft.dns_split_enabled" type="checkbox" :disabled="!profileDraft.dns_enable" />
          <span>启用 DNS 防泄漏分流（nameserver-policy）</span>
        </label>
        <div v-if="profileDraft.dns_split_enabled" class="form-grid">
          <label class="field field--wide">
            <span class="field-label">国外 DNS 代理组（不能包含 DIRECT）</span>
            <select v-model="profileDraft.dns_foreign_proxy_group" class="input">
              <option value="">请选择代理组</option>
              <option
                v-for="group in profileDraft.groups"
                :key="group.name"
                :value="group.name"
                :disabled="groupContainsDirect(group.name)"
              >
                {{ group.name }}{{ groupContainsDirect(group.name) ? "（包含 DIRECT，不可用）" : "" }}
              </option>
            </select>
          </label>
          <label class="field field--wide">
            <span class="field-label">国内 DNS（每行一个，走本地直连）</span>
            <textarea
              v-model="dnsCnNameserversText"
              class="input textarea"
              rows="3"
              placeholder="https://dns.alidns.com/dns-query"
            ></textarea>
          </label>
          <label class="field field--wide">
            <span class="field-label">国外 DNS（每行一个，必须使用 IP，自动追加 #代理组）</span>
            <textarea
              v-model="dnsForeignNameserversText"
              class="input textarea"
              rows="3"
              placeholder="https://1.1.1.1/dns-query"
            ></textarea>
          </label>
          <label class="field">
            <span class="field-label">default-nameserver（每行一个 IP）</span>
            <textarea
              v-model="dnsDefaultNameserversText"
              class="input textarea"
              rows="2"
              placeholder="223.5.5.5"
            ></textarea>
          </label>
          <label class="field">
            <span class="field-label">proxy-server-nameserver（每行一个 IP）</span>
            <textarea
              v-model="dnsProxyServerNameserversText"
              class="input textarea"
              rows="2"
              placeholder="119.29.29.29"
            ></textarea>
          </label>
        </div>
        <p v-if="profileDraft.dns_split_enabled" class="form-section-hint">
          国内域名使用国内 DNS；国外域名使用 Cloudflare / Google 等 DNS，并通过所选代理组查询。
          国外 DNS 必须填写 IP 形式的 DoH/TLS 地址，否则会因解析 DNS 服务器域名而泄漏。
          客户端仍需启用 DNS 劫持或 TUN 才能覆盖系统 DNS。
        </p>
        <div v-else class="form-grid">
          <label class="field field--wide">
            <span class="field-label">nameserver（每行一个）</span>
            <textarea
              v-model="dnsNameserversText"
              class="input textarea"
              rows="3"
              :disabled="!profileDraft.dns_enable"
              placeholder="223.5.5.5"
            ></textarea>
          </label>
          <label class="field field--wide">
            <span class="field-label">fallback（每行一个，可留空）</span>
            <textarea
              v-model="dnsFallbackText"
              class="input textarea"
              rows="3"
              :disabled="!profileDraft.dns_enable"
              placeholder="https://1.1.1.1/dns-query"
            ></textarea>
          </label>
        </div>
        <p v-if="!profileDraft.dns_split_enabled" class="form-section-hint">
          关闭 DNS 配置时不会生成 dns 段；启用时至少需要一个 nameserver。启用防泄漏分流后不再生成 fallback。
          未启用分流时，fallback 查询可能直连，无法保证国外 DNS 不泄漏。
        </p>
          </section>

          <section v-show="activeSection === 'groups'" class="config-pane">
            <div class="pane-heading pane-heading--actions">
              <div>
                <h3 class="pane-title">代理组</h3>
                <p class="form-section-hint">
                  成员顺序为：引用的其他组、DIRECT（如勾选）、节点（全部或按条件筛选）。
                  修改组名后会自动同步引用与规则。
                </p>
              </div>
              <button
                class="button button--ghost button--small"
                type="button"
                :disabled="profileDraft.groups.length >= 20"
                @click="addGroup"
              >
                添加代理组
              </button>
            </div>

            <div class="group-list">
        <article
          v-for="(group, index) in profileDraft.groups"
          :key="index"
          class="group-card"
          :class="{ 'group-card--expanded': isGroupExpanded(index) }"
        >
          <div class="group-card-header">
            <button class="group-toggle" type="button" :aria-expanded="isGroupExpanded(index)" @click="toggleGroup(index)">
              <span class="group-chevron" aria-hidden="true">{{ isGroupExpanded(index) ? "▾" : "▸" }}</span>
              <span class="group-title-block">
                <strong>{{ group.name || "未命名代理组" }}</strong>
                <span class="group-summary">{{ groupMembershipSummary(group) }}</span>
              </span>
            </button>
            <div class="card-actions group-card-actions">
              <select
                class="input group-template-select"
                title="为当前代理组插入分流规则"
                @change="handleGroupTemplateInsert(group, $event)"
              >
                <option value="">插入分流规则…</option>
                <option value="youtube">插入 YouTube 规则</option>
                <option value="ai">插入国外常用 AI 规则</option>
              </select>
              <button class="button button--small button--ghost" type="button" :disabled="index === 0" @click="moveGroup(index, -1)">上移</button>
              <button class="button button--small button--ghost" type="button" :disabled="index === profileDraft.groups.length - 1" @click="moveGroup(index, 1)">下移</button>
              <button class="button button--small button--danger" type="button" @click="removeGroup(index)">删除</button>
            </div>
          </div>
          <div v-show="isGroupExpanded(index)" class="group-card-body">
          <div class="strategy-group-grid">
            <label class="field">
              <span class="field-label">图标</span>
              <select class="input" :value="groupIcon(group.name)" @change="handleGroupIconChange(group, index, $event)">
                <option value="">无图标</option>
                <option v-for="option in groupIconOptions" :key="option.value" :value="option.value">
                  {{ option.label }}
                </option>
              </select>
            </label>
            <label class="field">
              <span class="field-label">名称（修改后会自动同步引用与规则）</span>
              <input :value="group.name" class="input" type="text" maxlength="64" @change="handleGroupNameChange(group, $event)" />
            </label>
            <label class="field">
              <span class="field-label">类型</span>
              <select v-model="group.type" class="input">
                <option value="select">select（手动选择）</option>
                <option value="url-test">url-test（自动测速）</option>
                <option value="fallback">fallback（故障切换）</option>
              </select>
            </label>
            <label class="field">
              <span class="field-label">节点来源</span>
              <select v-model="group.candidates" class="input">
                <option value="all">全部已启用节点</option>
                <option value="filtered">按条件筛选</option>
                <option value="none">不自动加入节点</option>
              </select>
            </label>
            <label class="field field--checkbox">
              <input v-model="group.include_direct" type="checkbox" :disabled="group.type === 'url-test'" />
              <span>包含 DIRECT</span>
            </label>
            <label class="field field--wide">
              <span class="field-label">引用其他代理组（可多选）</span>
              <select v-model="group.include_groups" class="input" multiple :disabled="group.type === 'url-test'">
                <option v-for="name in groupNamesExcept(group.name)" :key="name" :value="name">{{ name }}</option>
              </select>
            </label>

            <template v-if="group.candidates === 'filtered'">
              <label class="field">
                <span class="field-label">协议筛选</span>
                <select v-model="group.node_filter.protocol" class="input">
                  <option value="">全部协议</option>
                  <option v-for="protocol in profileOptions?.protocols ?? []" :key="protocol" :value="protocol">
                    {{ protocol }}
                  </option>
                </select>
              </label>
              <label class="field">
                <span class="field-label">订阅名称筛选</span>
                <select v-model="group.node_filter.subscription" class="input">
                  <option value="">全部订阅</option>
                  <option v-for="name in profileOptions?.subscriptions ?? []" :key="name" :value="name">
                    {{ name }}
                  </option>
                </select>
              </label>
              <label class="field">
                <span class="field-label">节点名称包含</span>
                <input v-model="group.node_filter.name_contains" class="input" type="text" maxlength="128" placeholder="留空表示不筛选" />
              </label>
            </template>

            <template v-if="group.type === 'url-test'">
              <label class="field">
                <span class="field-label">测速 URL</span>
                <input v-model="group.url" class="input" type="text" maxlength="2048" />
              </label>
              <label class="field">
                <span class="field-label">测速间隔（秒）</span>
                <input v-model.number="group.interval" class="input" type="number" min="30" max="86400" />
              </label>
              <label class="field">
                <span class="field-label">容差（毫秒）</span>
                <input v-model.number="group.tolerance" class="input" type="number" min="0" max="5000" />
              </label>
            </template>
          </div>
          </div>
        </article>
            </div>
            <p class="form-section-hint">
              代理组右侧的插入下拉框会把 YouTube 或国外常用 AI 规则写入“普通规则”，重复插入只会更新目标组。
            </p>
          </section>

          <section v-show="activeSection === 'direct'" class="config-pane">
            <div class="pane-heading pane-heading--actions">
              <div>
                <h3 class="pane-title">自定义直连规则</h3>
                <p class="form-section-hint">
                  这些规则会排在其他规则之前，目标固定为 <code>DIRECT</code>。域名自动小写，IP 网段自动规范化，重复规则会被合并。
                </p>
              </div>
              <button
                class="button button--ghost button--small"
                type="button"
                :disabled="profileDraft.direct_rules.length >= 200"
                @click="addDirectRule"
              >
                添加直连规则
              </button>
            </div>

            <div v-if="profileDraft.direct_rules.length" class="direct-table-wrap">
              <table class="direct-rules-table">
                <thead>
                  <tr>
                    <th>匹配方式</th>
                    <th>匹配内容与生成结果</th>
                    <th>no-resolve</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="(rule, index) in profileDraft.direct_rules" :key="index">
                    <td>
                      <select v-model="rule.type" class="input" @change="handleDirectRuleTypeChange(rule)">
                        <option v-for="option in directRuleTypeOptions" :key="option.value" :value="option.value">
                          {{ option.label }}
                        </option>
                      </select>
                    </td>
                    <td class="direct-content-cell">
                      <input
                        v-model="rule.value"
                        class="input"
                        type="text"
                        maxlength="255"
                        :placeholder="directRulePlaceholder(rule.type)"
                      />
                      <span class="direct-rule-preview">将生成：<code>{{ directRulePreview(rule) }}</code></span>
                    </td>
                    <td>
                      <label class="inline-check">
                        <input v-model="rule.no_resolve" type="checkbox" :disabled="!directRuleSupportsNoResolve(rule.type)" />
                        <span>启用</span>
                      </label>
                    </td>
                    <td class="direct-row-actions">
                      <button class="button button--small button--ghost" type="button" title="上移" aria-label="上移" :disabled="index === 0" @click="moveDirectRule(index, -1)">↑</button>
                      <button class="button button--small button--ghost" type="button" title="下移" aria-label="下移" :disabled="index === profileDraft.direct_rules.length - 1" @click="moveDirectRule(index, 1)">↓</button>
                      <button class="button button--small button--danger" type="button" @click="removeDirectRule(index)">删除</button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div v-else class="config-empty">
              还没有自定义直连规则。局域网、NAS 或固定域名需要绕过代理时，可在这里添加。
            </div>
            <p class="form-section-hint">已添加 {{ profileDraft.direct_rules.length }} / 200 条。</p>
          </section>

          <section v-show="activeSection === 'rules'" class="config-pane">
            <div class="pane-heading">
              <div>
                <h3 class="pane-title">普通规则</h3>
                <p class="form-section-hint">
                  每行一条 Mihomo 规则。代理组下拉框中的模板会插入到最后的 <code>MATCH</code> 之前。
                </p>
              </div>
            </div>
            <label class="field field--wide">
              <span class="field-label">规则列表</span>
              <textarea
                v-model="rulesText"
                class="input textarea config-rule-editor"
                rows="18"
                placeholder="GEOIP,LAN,DIRECT,no-resolve"
              ></textarea>
            </label>
            <p class="form-section-hint">
              最后一条必须是 <code>MATCH,&lt;代理组&gt;</code>，否则未匹配流量会被拒绝；保存或生成前由后端统一校验。
            </p>
          </section>
        </template>
        <p v-else class="hint">策略加载中…</p>
      </section>

      <aside class="card config-preview">
        <div class="preview-header">
          <div>
            <span class="preview-kicker">YAML 预览</span>
            <h2 class="card-title">{{ yamlTitle }}</h2>
          </div>
          <span class="badge" :class="yamlSource === 'preview' ? 'badge--pending' : 'badge--outline'">
            {{ yamlSource === "preview" ? "草稿" : yamlSource === "current" ? "已保存" : "空" }}
          </span>
        </div>
        <p class="preview-note">生成或校验失败时不会覆盖上一份可用配置，磁盘上始终保留最后一次成功的结果。</p>
        <div class="preview-content">
          <div v-if="validation" class="import-summary">
            <p v-if="validation.valid" class="alert">校验通过：结构与引用关系均正常。</p>
            <div v-else class="alert alert--error">
              <p>校验未通过：</p>
              <ul class="list list--compact">
                <li v-for="item in validation.errors" :key="item">{{ item }}</li>
              </ul>
            </div>
          </div>

          <div v-if="warnings.length" class="alert alert--warning">
            <p>以下节点未写入配置：</p>
            <ul class="list list--compact">
              <li v-for="item in warnings" :key="item">{{ item }}</li>
            </ul>
          </div>

          <pre v-if="yamlText" class="mono-block yaml-preview">{{ yamlText }}</pre>
          <div v-else class="preview-placeholder">
            <strong>尚未生成配置</strong>
            <p>点击顶部“预览草稿”查看当前参数生成的 YAML，确认无误后点击“保存并生成”。</p>
          </div>
        </div>
      </aside>
    </div>

    <section class="card config-subscription">
      <div class="subscription-header">
        <div>
          <h2 class="card-title">订阅输出</h2>
          <p class="card-text">
            该链接使用独立的随机令牌，不需要管理员登录即可访问，适合在 Mihomo 中作为
            <code>proxy-providers</code> 的 <code>url</code> 使用。令牌可随时重置，重置后旧链接立即失效。
          </p>
        </div>
        <span class="badge badge--outline">独立令牌</span>
      </div>
      <div class="subscription-link-row">
        <code class="mono-block subscription-url">{{ subscriptionUrl || "—" }}</code>
        <div class="card-actions">
          <button class="button button--ghost button--small" type="button" :disabled="!subscriptionUrl" @click="copySubscriptionUrl">
            {{ copied ? "已复制" : "复制链接" }}
          </button>
          <button class="button button--danger button--small" type="button" :disabled="busyAction !== ''" @click="handleRotate">
            {{ busyAction === "rotate" ? "重置中…" : "重置令牌" }}
          </button>
        </div>
      </div>
      <p class="hint">该令牌等同于配置读取权限，请勿公开分享。管理接口仍由登录认证保护。</p>
    </section>
  </div>
</template>

<style scoped>
.config-page {
  gap: 14px;
}

.config-actionbar {
  backdrop-filter: blur(12px);
  background: rgba(255, 255, 255, 0.96);
  border: 1px solid var(--color-border);
  border-radius: 12px;
  box-shadow: 0 8px 24px rgba(20, 30, 50, 0.08);
  padding: 12px 16px;
  position: sticky;
  top: 0;
  z-index: 20;
}

.actionbar-main {
  align-items: center;
  display: flex;
  gap: 14px;
  justify-content: space-between;
}

.actionbar-status,
.actionbar-actions {
  align-items: center;
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.actionbar-status {
  min-width: 0;
}

.actionbar-label {
  color: var(--color-text-muted);
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
}

.actionbar-meta {
  color: var(--color-text-muted);
  font-size: 12px;
  white-space: nowrap;
}

.actionbar-actions {
  justify-content: flex-end;
}

.config-detail-panel {
  border-top: 1px solid var(--color-border);
  display: grid;
  gap: 10px 18px;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  margin-top: 12px;
  padding-top: 12px;
}

.config-detail-panel div {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.config-detail-panel span {
  color: var(--color-text-muted);
  font-size: 11px;
}

.config-detail-panel strong {
  font-size: 13px;
  font-weight: 600;
  overflow-wrap: anywhere;
}

.detail-mono {
  font-family: Consolas, "Courier New", monospace;
}

.config-layout {
  align-items: start;
  display: grid;
  gap: 18px;
  grid-template-columns: minmax(0, 1.45fr) minmax(360px, 0.8fr);
}

.config-editor {
  min-width: 0;
}

.config-editor-header,
.subscription-header {
  align-items: flex-start;
  display: flex;
  gap: 16px;
  justify-content: space-between;
}

.config-editor-header .card-actions {
  flex-shrink: 0;
}

.config-editor-header .button {
  white-space: nowrap;
}

.template-strip {
  align-items: center;
  border-bottom: 1px solid var(--color-border);
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 16px;
  padding-bottom: 14px;
}

.template-label {
  color: var(--color-text-muted);
  font-size: 12px;
  font-weight: 600;
}

.template-meta {
  color: var(--color-text-muted);
  font-size: 12px;
  margin-left: auto;
}

.config-tabs {
  display: flex;
  gap: 6px;
  margin-top: 14px;
  overflow-x: auto;
  padding-bottom: 12px;
}

.config-tab {
  align-items: flex-start;
  background: transparent;
  border: 1px solid transparent;
  border-radius: 9px;
  color: var(--color-text-muted);
  cursor: pointer;
  display: flex;
  flex-direction: column;
  flex-shrink: 0;
  gap: 1px;
  min-width: 112px;
  padding: 8px 10px;
  text-align: left;
}

.config-tab:hover {
  background: #f7f9fc;
  border-color: var(--color-border);
}

.config-tab--active {
  background: #eef4ff;
  border-color: #cbdcff;
  color: var(--color-primary);
}

.tab-label {
  font-size: 13px;
  font-weight: 600;
}

.tab-hint {
  font-size: 11px;
  white-space: nowrap;
}

.tab-count {
  background: rgba(47, 111, 237, 0.1);
  border-radius: 999px;
  font-size: 10px;
  line-height: 1.6;
  margin-top: 3px;
  padding: 0 6px;
}

.config-pane {
  padding-top: 4px;
}

.pane-heading {
  margin-bottom: 12px;
}

.pane-heading--actions {
  align-items: flex-start;
  display: flex;
  gap: 16px;
  justify-content: space-between;
}

.pane-heading--actions > .button {
  flex-shrink: 0;
  white-space: nowrap;
}

.pane-title {
  font-size: 15px;
  margin: 0 0 4px;
}

.pane-heading .form-section-hint {
  margin-bottom: 0;
}

.group-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.group-card {
  background: var(--color-surface);
  border: 1px solid var(--color-border);
  border-radius: 10px;
  overflow: hidden;
}

.group-card--expanded {
  border-color: #c9d7ef;
  box-shadow: 0 4px 14px rgba(31, 50, 80, 0.06);
}

.group-card-header {
  align-items: center;
  background: #fafbfc;
  display: flex;
  gap: 12px;
  justify-content: space-between;
  padding: 10px 12px;
}

.group-card--expanded .group-card-header {
  border-bottom: 1px solid var(--color-border);
}

.group-toggle {
  align-items: center;
  background: none;
  border: 0;
  color: inherit;
  cursor: pointer;
  display: flex;
  flex: 1;
  gap: 9px;
  min-width: 190px;
  padding: 0;
  text-align: left;
}

.group-chevron {
  color: var(--color-text-muted);
  font-size: 13px;
  width: 12px;
}

.group-title-block {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
}

.group-title-block strong {
  font-size: 14px;
  overflow-wrap: anywhere;
}

.group-summary {
  color: var(--color-text-muted);
  font-size: 11px;
}

.group-card-actions {
  flex-wrap: wrap;
  justify-content: flex-end;
}

.group-card-body {
  padding: 14px;
}

.direct-table-wrap {
  border: 1px solid var(--color-border);
  border-radius: 9px;
  overflow-x: auto;
}

.direct-rules-table {
  border-collapse: collapse;
  min-width: 640px;
  width: 100%;
}

.direct-rules-table th {
  background: #f8f9fb;
  color: var(--color-text-muted);
  font-size: 11px;
  font-weight: 600;
  padding: 8px 10px;
  text-align: left;
  white-space: nowrap;
}

.direct-rules-table td {
  border-top: 1px solid var(--color-border);
  padding: 8px;
  vertical-align: top;
}

.direct-rules-table td > .input {
  min-width: 165px;
}

.direct-content-cell {
  min-width: 245px;
}

.direct-content-cell > .input {
  min-width: 225px;
  width: 100%;
}

.direct-rule-preview {
  color: var(--color-text-muted);
  display: block;
  font-size: 11px;
  margin-top: 4px;
  overflow-wrap: anywhere;
}

.inline-check {
  align-items: center;
  display: inline-flex;
  gap: 6px;
  white-space: nowrap;
}

.direct-row-actions {
  white-space: nowrap;
}

.direct-row-actions .button {
  padding-left: 7px;
  padding-right: 7px;
}

.direct-row-actions .button + .button {
  margin-left: 4px;
}

.config-empty {
  background: #fafbfc;
  border: 1px dashed var(--color-border);
  border-radius: 9px;
  color: var(--color-text-muted);
  font-size: 13px;
  padding: 22px;
  text-align: center;
}

.config-rule-editor {
  font-size: 12.5px;
  min-height: 360px;
}

.config-preview {
  display: flex;
  flex-direction: column;
  max-height: calc(100vh - 116px);
  overflow: hidden;
  position: sticky;
  top: 96px;
}

.preview-header {
  align-items: flex-start;
  border-bottom: 1px solid var(--color-border);
  display: flex;
  gap: 12px;
  justify-content: space-between;
  padding: 16px 18px 12px;
}

.preview-kicker {
  color: var(--color-text-muted);
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.1em;
  text-transform: uppercase;
}

.preview-header .card-title {
  font-size: 14px;
  margin: 2px 0 0;
}

.preview-note {
  color: var(--color-text-muted);
  font-size: 11px;
  margin: 0;
  padding: 10px 18px 0;
}

.preview-content {
  overflow: auto;
  padding: 12px 18px 18px;
}

.preview-content .yaml-preview {
  margin-top: 10px;
  max-height: none;
}

.preview-placeholder {
  background: #fafbfc;
  border: 1px dashed var(--color-border);
  border-radius: 9px;
  color: var(--color-text-muted);
  padding: 18px;
}

.preview-placeholder strong {
  color: var(--color-text);
  display: block;
  font-size: 13px;
  margin-bottom: 4px;
}

.preview-placeholder p {
  font-size: 12px;
  margin: 0;
}

.subscription-header {
  align-items: center;
}

.subscription-link-row {
  align-items: center;
  display: flex;
  gap: 12px;
  margin-top: 12px;
}

.subscription-url {
  flex: 1;
  min-width: 0;
  overflow-wrap: anywhere;
}

@media (max-width: 1180px) {
  .config-layout {
    grid-template-columns: minmax(0, 1fr);
  }

  .config-preview {
    max-height: none;
    position: static;
  }
}

@media (max-width: 760px) {
  .actionbar-main,
  .config-editor-header,
  .subscription-header,
  .subscription-link-row {
    align-items: stretch;
    flex-direction: column;
  }

  .actionbar-actions {
    justify-content: flex-start;
  }

  .template-meta {
    margin-left: 0;
  }

  .pane-heading--actions {
    flex-direction: column;
  }

  .group-card-header {
    align-items: flex-start;
    flex-direction: column;
  }

  .group-card-actions {
    justify-content: flex-start;
  }
}
</style>
