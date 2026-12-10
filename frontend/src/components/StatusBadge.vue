<script setup lang="ts">
import { computed } from "vue";

const props = defineProps<{
  status: string;
}>();

const label = computed(() => {
  switch (props.status) {
    case "ok":
      return "正常";
    case "degraded":
      return "部分异常";
    case "error":
      return "异常";
    default:
      return props.status;
  }
});

const modifier = computed(() => {
  switch (props.status) {
    case "ok":
      return "badge--ok";
    case "degraded":
      return "badge--warning";
    case "error":
      return "badge--error";
    default:
      return "badge--muted";
  }
});
</script>

<template>
  <span class="badge" :class="modifier">{{ label }}</span>
</template>