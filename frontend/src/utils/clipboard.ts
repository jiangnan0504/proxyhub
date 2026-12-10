/** 复制文本到剪贴板。 */

/**
 * 优先使用异步剪贴板 API；它只在安全上下文（HTTPS 或 localhost）可用，
 * 因此通过 HTTP + IP 访问时需要退回到 execCommand 方案。
 */
export async function copyText(text: string): Promise<void> {
  if (window.isSecureContext && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // 权限被拒绝时继续尝试旧方案
    }
  }

  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.top = "0";
  textarea.style.left = "0";
  textarea.style.width = "1px";
  textarea.style.height = "1px";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.focus();
  textarea.select();
  textarea.setSelectionRange(0, textarea.value.length);
  let copied = false;
  try {
    copied = document.execCommand("copy");
  } finally {
    document.body.removeChild(textarea);
  }
  if (!copied) {
    throw new Error("clipboard_unavailable");
  }
}

/** 面向用户复制的失败提示。 */
export function describeCopyError(error: unknown): string {
  if (error instanceof Error && error.message === "clipboard_unavailable") {
    return "浏览器不允许自动复制，请在新窗口中打开本页（HTTPS 或 localhost）后重试。";
  }
  return "复制失败，请稍后重试。";
}
