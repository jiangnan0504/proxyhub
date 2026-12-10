<script setup lang="ts">
withDefaults(
  defineProps<{
    open: boolean;
    title: string;
    /** 弹窗最大宽度 */
    maxWidth?: string;
    /** 是否显示底部操作区 */
    showFooter?: boolean;
  }>(),
  { maxWidth: "620px", showFooter: true },
);

const emit = defineEmits<{ close: [] }>();
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="emit('close')">
      <div class="modal" :style="{ maxWidth }" role="dialog" aria-modal="true">
        <header class="modal-header">
          <h3 class="modal-title">{{ title }}</h3>
          <button class="icon-button" type="button" aria-label="关闭" @click="emit('close')">✕</button>
        </header>
        <div class="modal-body">
          <slot />
        </div>
        <footer v-if="showFooter" class="modal-footer">
          <slot name="footer" />
        </footer>
      </div>
    </div>
  </Teleport>
</template>