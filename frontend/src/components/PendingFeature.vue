<script setup lang="ts">
withDefaults(
  defineProps<{
    /** 计划实现的内容 */
    items?: string[];
    /** 补充说明 */
    note?: string;
  }>(),
  { items: () => [], note: "" },
);
</script>

<template>
  <section class="card card--pending">
    <div class="pending-header">
      <span class="badge badge--pending">尚未实现</span>
      <h2 class="pending-title">该功能将在后续阶段开发</h2>
    </div>
    <p class="pending-text">
      该模块尚未进入开发阶段，因此本页面没有任何真实数据，也不会发起任何真实请求。
    </p>
    <ul v-if="items.length" class="pending-list">
      <li v-for="item in items" :key="item">{{ item }}</li>
    </ul>
    <p v-if="note" class="pending-note">{{ note }}</p>
  </section>
</template>