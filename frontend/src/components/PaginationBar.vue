<script setup lang="ts">
import { computed } from "vue";

const props = defineProps<{
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
}>();

const emit = defineEmits<{ "update:page": [value: number] }>();

const canGoPrev = computed(() => props.page > 1);
const canGoNext = computed(() => props.page < Math.max(props.totalPages, 1));

function go(target: number): void {
  if (target < 1 || target > Math.max(props.totalPages, 1) || target === props.page) {
    return;
  }
  emit("update:page", target);
}
</script>

<template>
  <div class="pagination">
    <span class="pagination-summary">
      共 {{ total }} 条，第 {{ page }} / {{ Math.max(totalPages, 1) }} 页
    </span>
    <div class="pagination-actions">
      <button class="button button--ghost" type="button" :disabled="!canGoPrev" @click="go(page - 1)">
        上一页
      </button>
      <button class="button button--ghost" type="button" :disabled="!canGoNext" @click="go(page + 1)">
        下一页
      </button>
    </div>
  </div>
</template>