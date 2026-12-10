<script setup lang="ts">
import PendingFeature from "@/components/PendingFeature.vue";

defineProps<{
  /** 模块名称 */
  title: string;
  /** 模块职责说明 */
  summary: string;
  /** 计划实现的功能点 */
  items: string[];
  /** 额外说明 */
  note?: string;
}>();
</script>

<template>
  <div class="page">
    <section class="card">
      <h2 class="card-title">{{ title }}</h2>
      <p class="card-text">{{ summary }}</p>
      <div class="meta-row">
        <span class="badge badge--muted">后续阶段</span>
        <span class="badge badge--pending">尚未实现</span>
      </div>
    </section>

    <PendingFeature :items="items" :note="note" />
  </div>
</template>