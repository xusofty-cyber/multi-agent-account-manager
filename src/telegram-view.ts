import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  AccountRecord,
  ManagerSnapshot,
  ProviderInfo,
  TdlibRuntimeStatus,
  TelegramAccountSnapshot,
  TelegramFingerprint,
} from "./types";

function esc(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatTgTime(unixSec: number): string {
  if (!unixSec) return "";
  const d = new Date(unixSec * 1000);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}

export interface TelegramUiContext {
  rerender: () => void;
  onSnapshotUpdated: (snap: ManagerSnapshot) => void;
}

const tgSnapshots = new Map<string, TelegramAccountSnapshot>();
const tgActiveChatByUuid = new Map<string, number>();
const tgSearchDraftByUuid = new Map<string, string>();
const tgMsgDraftByUuid = new Map<string, string>();
const tgPhoneDraftByUuid = new Map<string, string>();
const tgCodeDraftByUuid = new Map<string, string>();
const tgPasswordDraftByUuid = new Map<string, string>();
const tgFingerprintExpandedByUuid = new Map<string, boolean>();
const tgSettingsOpenByUuid = new Map<string, boolean>();
const tgProfileDraftByUuid = new Map<
  string,
  { firstName: string; lastName: string; username: string; bio: string }
>();
const tgBusyByUuid = new Map<string, string>();
const tgErrorByUuid = new Map<string, string>();
const tgFetchInFlight = new Set<string>();
const tgPendingRefresh = new Set<string>();
let tgRuntimeStatusCache: TdlibRuntimeStatus | null = null;
let tgListenerInitialized = false;

function redactProxyUrl(raw: string): string {
  try {
    const u = new URL(raw);
    if (u.username || u.password) {
      u.username = u.username ? "***" : "";
      u.password = u.password ? "***" : "";
    }
    return u.toString();
  } catch {
    return raw.replace(/\/\/[^@/]+@/, "//***:***@");
  }
}

export function ensureTelegramEventListener(ctx: TelegramUiContext): void {
  if (tgListenerInitialized) return;
  tgListenerInitialized = true;
  void listen<{ uuid?: string }>("telegram-state-updated", (event) => {
    const uuid = event.payload?.uuid;
    if (!uuid) return;
    void refreshTelegramAccountState(uuid, ctx);
  });
}

export async function refreshTelegramAccountState(
  uuid: string,
  ctx: TelegramUiContext
): Promise<void> {
  if (tgFetchInFlight.has(uuid)) {
    tgPendingRefresh.add(uuid);
    return;
  }
  tgFetchInFlight.add(uuid);
  try {
    const snap = await invoke<TelegramAccountSnapshot>("get_telegram_account_state", { uuid });
    tgSnapshots.set(uuid, snap);
    if (!tgRuntimeStatusCache || tgRuntimeStatusCache.available !== snap.runtimeAvailable) {
      tgRuntimeStatusCache = await invoke<TdlibRuntimeStatus>("get_tdlib_runtime_status").catch(
        () => tgRuntimeStatusCache
      );
    }
    const activeRoot = document.querySelector<HTMLElement>(".tg-stage-root");
    if (activeRoot?.dataset.tgUuid === uuid) {
      const focused = document.activeElement;
      const focusId =
        focused instanceof HTMLInputElement || focused instanceof HTMLTextAreaElement
          ? activeRoot.contains(focused)
            ? focused.id
            : ""
          : "";
      const selStart =
        focused instanceof HTMLInputElement || focused instanceof HTMLTextAreaElement
          ? focused.selectionStart
          : null;
      const selEnd =
        focused instanceof HTMLInputElement || focused instanceof HTMLTextAreaElement
          ? focused.selectionEnd
          : null;
      ctx.rerender();
      if (focusId) {
        requestAnimationFrame(() => {
          const nextEl = document.getElementById(focusId);
          if (nextEl instanceof HTMLInputElement || nextEl instanceof HTMLTextAreaElement) {
            nextEl.focus({ preventScroll: true });
            if (selStart !== null && selEnd !== null) {
              try {
                nextEl.setSelectionRange(selStart, selEnd);
              } catch {}
            }
          }
        });
      }
    }
  } catch (err) {
    tgErrorByUuid.set(uuid, String(err));
  } finally {
    tgFetchInFlight.delete(uuid);
    if (tgPendingRefresh.delete(uuid)) {
      void refreshTelegramAccountState(uuid, ctx);
    }
  }
}

export function renderTelegramStageView(
  _state: ManagerSnapshot,
  provider: ProviderInfo,
  acc: AccountRecord,
  ctx: TelegramUiContext
): string {
  ensureTelegramEventListener(ctx);

  const uuid = acc.uuid;
  const tg = tgSnapshots.get(uuid);
  if (!tg && !tgFetchInFlight.has(uuid)) {
    void refreshTelegramAccountState(uuid, ctx);
  }

  const fp = tg?.fingerprint ?? acc.telegramFingerprint ?? null;
  const busy = tgBusyByUuid.get(uuid) ?? "";
  const errMsg = tgErrorByUuid.get(uuid) || tg?.lastError || "";
  const runtimeAvailable = tg?.runtimeAvailable ?? tgRuntimeStatusCache?.available ?? true;
  const proxyStatus =
    tg?.proxyStatus ||
    (acc.proxyPoolId
      ? "代理池路由"
      : acc.proxyUrl
        ? redactProxyUrl(acc.proxyUrl)
        : "直连 (未配置代理)");
  const fpExpanded = tgFingerprintExpandedByUuid.get(uuid) ?? false;
  const settingsOpen = tgSettingsOpenByUuid.get(uuid) ?? false;
  const authKind = tg?.authState.kind ?? "stopped";

  const fpBadgeHtml = fp
    ? `<button id="tg-toggle-fp-btn" class="tg-fp-pill" type="button" title="点击查看/编辑锁定指纹">${esc(
        fp.deviceModel
      )} · ${esc(fp.systemVersion)} · ${esc(fp.systemLanguageCode)}</button>`
    : "";

  const fpDetailHtml =
    fp && fpExpanded
      ? `
      <div class="tg-fp-drawer">
        <div class="tg-fp-grid">
          <label><span>设备型号 (device_model)</span><input id="tg-fp-device" class="modal-input" value="${esc(fp.deviceModel)}" /></label>
          <label><span>系统版本 (system_version)</span><input id="tg-fp-sysver" class="modal-input" value="${esc(fp.systemVersion)}" /></label>
          <label><span>客户端版本 (application_version)</span><input id="tg-fp-appver" class="modal-input" value="${esc(fp.applicationVersion)}" /></label>
          <label><span>系统语言 (system_language_code)</span><input id="tg-fp-lang" class="modal-input" value="${esc(fp.systemLanguageCode)}" /></label>
          <label><span>自定义 API ID (可选)</span><input id="tg-fp-apiid" class="modal-input" placeholder="默认 2040" value="${fp.apiId ? String(fp.apiId) : ""}" /></label>
          <label><span>自定义 API Hash (可选)</span><input id="tg-fp-apihash" type="password" class="modal-input" placeholder="默认内置公开凭据" value="${esc(fp.apiHash ?? "")}" /></label>
        </div>
        <div class="tg-fp-actions">
          <button id="tg-fp-regen-btn" class="btn" type="button" ${busy ? "disabled" : ""}>随机重新生成指纹</button>
          <button id="tg-fp-save-btn" class="btn primary" type="button" ${busy ? "disabled" : ""}>保存并锁定指纹</button>
        </div>
      </div>
    `
      : "";

  const runtimeBannerHtml = !runtimeAvailable
    ? `
      <div class="tg-runtime-banner">
        <div>
          <strong>未检测到 TDLib 原生动态库 (tdjson.dll)</strong>
          <div class="tg-runtime-sub">可一键从 NuGet 官方源自动下载并安装到应用数据目录（支持当前账号代理）。</div>
        </div>
        <button id="tg-install-runtime-btn" class="btn primary" type="button" ${busy ? "disabled" : ""}>${
          busy === "install" ? "正在下载安装..." : "一键下载安装 TDLib"
        }</button>
      </div>
    `
    : "";

  let bodyHtml = "";
  if (authKind === "ready" && tg && settingsOpen) {
    const draft = tgProfileDraftByUuid.get(uuid) ?? {
      firstName: tg.me?.firstName ?? "",
      lastName: tg.me?.lastName ?? "",
      username: tg.me?.username ?? "",
      bio: tg.bio ?? "",
    };
    const sessionsHtml =
      tg.activeSessions.length > 0
        ? tg.activeSessions
            .map((s) => {
              const label = `${s.deviceModel || s.platform || "未知设备"} · ${s.applicationName} ${s.applicationVersion}`.trim();
              const meta = [s.systemVersion, s.country, s.ip].filter(Boolean).join(" · ");
              return `
                <div class="tg-session-row">
                  <div class="tg-session-info">
                    <div class="tg-session-title">
                      <span>${esc(label)}</span>
                      ${s.isCurrent ? `<span class="tg-session-cur">当前设备</span>` : ""}
                    </div>
                    <div class="tg-session-meta">${esc(meta || "未知来源")}</div>
                  </div>
                  ${
                    !s.isCurrent
                      ? `<button class="btn danger mini-test-btn" data-tg-term-sid="${esc(s.id)}" type="button" ${
                          busy ? "disabled" : ""
                        }>踢出</button>`
                      : ""
                  }
                </div>
              `;
            })
            .join("")
        : `<div class="tg-empty-hint">暂无设备列表，可点击刷新设备</div>`;

    bodyHtml = `
      <div class="tg-settings-scroll">
        <div class="tg-settings-grid">
          <section class="tg-settings-card">
            <div class="tg-settings-card-hdr">
              <strong>个人资料</strong>
              <span class="tg-settings-sub">ID: ${tg.me?.id ?? "-"} ${tg.me?.phoneNumber ? `· +${esc(tg.me.phoneNumber)}` : ""}</span>
            </div>
            <div class="tg-fp-grid">
              <label><span>名字 (First Name)</span><input id="tg-prof-first" class="modal-input" value="${esc(draft.firstName)}" /></label>
              <label><span>姓氏 (Last Name)</span><input id="tg-prof-last" class="modal-input" value="${esc(draft.lastName)}" /></label>
              <label><span>用户名 (@username)</span><input id="tg-prof-user" class="modal-input" placeholder="不含 @，留空则不修改" value="${esc(draft.username)}" /></label>
              <label><span>个人简介 (Bio)</span><input id="tg-prof-bio" class="modal-input" maxlength="70" value="${esc(draft.bio)}" /></label>
            </div>
            <div class="tg-fp-actions">
              <button id="tg-prof-save-btn" class="btn primary" type="button" ${busy ? "disabled" : ""}>${
                busy === "profile" ? "正在保存..." : "保存个人资料"
              }</button>
            </div>
          </section>

          <section class="tg-settings-card">
            <div class="tg-settings-card-hdr">
              <strong>已登录设备 (${tg.activeSessions.length})</strong>
              <div class="tg-settings-hdr-btns">
                <button id="tg-sessions-refresh-btn" class="btn mini-test-btn" type="button" ${busy ? "disabled" : ""}>刷新设备</button>
                <button id="tg-sessions-term-all-btn" class="btn danger mini-test-btn" type="button" ${
                  busy || !tg.activeSessions.some((s) => !s.isCurrent) ? "disabled" : ""
                }>踢出其他所有设备</button>
              </div>
            </div>
            <div class="tg-sessions-list">${sessionsHtml}</div>
          </section>

          <section class="tg-settings-card">
            <div class="tg-settings-card-hdr">
              <strong>本地缓存与代理隔离</strong>
              <span class="tg-settings-sub">缓存占用: ${esc(tg.storageSummary || "未知")}</span>
            </div>
            <p class="tg-settings-desc">当前代理通道：<strong>${esc(proxyStatus)}</strong>。数据隔离存储在账号独立目录的 tg_db 与 tg_files 下。</p>
            <div class="tg-fp-actions">
              <button id="tg-optimize-storage-btn" class="btn" type="button" ${busy ? "disabled" : ""}>${
                busy === "storage" ? "清理中..." : "清理 7 天前媒体缓存"
              }</button>
            </div>
          </section>
        </div>
      </div>
    `;
  } else if (authKind === "ready" && tg) {
    const searchQ = (tgSearchDraftByUuid.get(uuid) ?? "").trim().toLowerCase();
    const filteredChats = tg.chats.filter(
      (c) => !searchQ || c.title.toLowerCase().includes(searchQ)
    );
    let activeChatId = tgActiveChatByUuid.get(uuid);
    if (!activeChatId && filteredChats.length > 0) {
      activeChatId = filteredChats[0].id;
      tgActiveChatByUuid.set(uuid, activeChatId);
      void invoke("get_telegram_chat_history", { uuid, chatId: activeChatId, limit: 40 }).catch(() => {});
    }
    const activeChat = filteredChats.find((c) => c.id === activeChatId) ?? tg.chats.find((c) => c.id === activeChatId);
    const messages = activeChatId ? tg.activeChatMessages[String(activeChatId)] ?? [] : [];
    const msgDraft = tgMsgDraftByUuid.get(uuid) ?? "";

    const chatRowsHtml =
      filteredChats.length > 0
        ? filteredChats
            .map((c) => {
              const isActive = c.id === activeChatId;
              const initial = Array.from(c.title.trim())[0]?.toUpperCase() || "T";
              return `
                <button class="tg-chat-item ${isActive ? "active" : ""}" data-tg-chat-id="${c.id}" type="button">
                  <div class="tg-chat-avatar">${esc(initial)}</div>
                  <div class="tg-chat-meta">
                    <div class="tg-chat-top">
                      <span class="tg-chat-title">${esc(c.title)}</span>
                      <span class="tg-chat-time">${esc(formatTgTime(c.lastMessageDate))}</span>
                    </div>
                    <div class="tg-chat-bottom">
                      <span class="tg-chat-preview">${esc(c.lastMessagePreview || "")}</span>
                      ${c.unreadCount > 0 ? `<span class="tg-chat-unread">${c.unreadCount}</span>` : ""}
                    </div>
                  </div>
                </button>
              `;
            })
            .join("")
        : `<div class="tg-empty-hint">暂无会话，可点击上方刷新加载</div>`;

    const msgRowsHtml =
      messages.length > 0
        ? messages
            .map(
              (m) => `
              <div class="tg-msg-row ${m.isOutgoing ? "out" : "in"}">
                <div class="tg-msg-bubble">
                  ${!m.isOutgoing ? `<div class="tg-msg-sender">${esc(m.senderName)}</div>` : ""}
                  <div class="tg-msg-text">${esc(m.text)}</div>
                  <div class="tg-msg-time">${esc(formatTgTime(m.date))}</div>
                </div>
              </div>
            `
            )
            .join("")
        : `<div class="tg-empty-hint">${activeChat ? "暂无消息记录，或正在拉取历史消息..." : "请在左侧选择一个会话"}</div>`;

    bodyHtml = `
      <div class="tg-chat-workspace">
        <aside class="tg-chat-sidebar">
          <div class="tg-chat-search-wrap">
            <input id="tg-chat-search" class="modal-input" placeholder="搜索会话..." value="${esc(tgSearchDraftByUuid.get(uuid) ?? "")}" />
          </div>
          <div class="tg-chat-list">${chatRowsHtml}</div>
        </aside>
        <section class="tg-chat-main">
          <div class="tg-chat-main-hdr">
            <div>
              <strong>${esc(activeChat?.title || "未选择会话")}</strong>
              ${activeChat ? `<span class="tg-chat-type-tag">${esc(activeChat.chatType)}</span>` : ""}
            </div>
            ${
              activeChat
                ? `<button id="tg-reload-history-btn" class="btn mini-test-btn" type="button">拉取历史</button>`
                : ""
            }
          </div>
          <div class="tg-msg-scroll" id="tg-msg-scroll">${msgRowsHtml}</div>
          <div class="tg-composer">
            <textarea id="tg-msg-input" class="modal-textarea" rows="2" placeholder="${
              activeChat ? `发送消息给 ${esc(activeChat.title)}（Enter 发送，Shift+Enter 换行）` : "请先选择会话"
            }" ${!activeChat ? "disabled" : ""}>${esc(msgDraft)}</textarea>
            <button id="tg-send-msg-btn" class="btn primary" type="button" ${!activeChat || busy === "send" ? "disabled" : ""}>发送</button>
          </div>
        </section>
      </div>
    `;
  } else {
    let authCardHtml = "";
    if (authKind === "stopped" || authKind === "closed") {
      authCardHtml = `
        <p class="tg-auth-desc">每个 Telegram 账号拥有独立的 TDLib 数据库目录、独立代理路由与锁定设备指纹。</p>
        <div class="tg-auth-actions">
          <button id="tg-start-btn" class="btn primary" type="button" ${!runtimeAvailable || busy ? "disabled" : ""}>${
            busy === "start" ? "正在启动引擎..." : "启动 Telegram 客户端"
          }</button>
        </div>
      `;
    } else if (authKind === "waitTdlibParameters" || authKind === "loggingOut") {
      authCardHtml = `<p class="tg-auth-desc">${authKind === "loggingOut" ? "正在安全退出登录..." : "正在初始化 TDLib 参数与代理链路..."}</p>`;
    } else if (authKind === "waitOtherDeviceConfirmation" && tg?.authState.kind === "waitOtherDeviceConfirmation") {
      const qrDataUrl = tg.authState.qrSvg
        ? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(tg.authState.qrSvg)}`
        : "";
      authCardHtml = `
        <p class="tg-auth-desc">请打开手机端 Telegram → 设置 → 设备 → 扫描二维码</p>
        <div class="tg-qr-wrap">${
          qrDataUrl
            ? `<img src="${qrDataUrl}" alt="Telegram QR" width="210" height="210" />`
            : "<div>二维码生成中...</div>"
        }</div>
        <div class="tg-auth-actions">
          <button id="tg-switch-phone-btn" class="btn" type="button" ${busy ? "disabled" : ""}>重启并改用手机号登录</button>
        </div>
      `;
    } else if (authKind === "waitPhoneNumber") {
      const phoneVal = tgPhoneDraftByUuid.get(uuid) ?? "";
      authCardHtml = `
        <p class="tg-auth-desc">输入带国际区号的手机号（如 +8613800138000 / +1...），或切换到二维码扫码登录。</p>
        <div class="tg-auth-form">
          <input id="tg-phone-input" class="modal-input" placeholder="+86..." value="${esc(phoneVal)}" />
          <div class="tg-auth-actions">
            <button id="tg-send-phone-btn" class="btn primary" type="button" ${busy ? "disabled" : ""}>发送验证码</button>
            <button id="tg-request-qr-btn" class="btn" type="button" ${busy ? "disabled" : ""}>生成扫码二维码</button>
          </div>
        </div>
      `;
    } else if (authKind === "waitCode" && tg?.authState.kind === "waitCode") {
      const codeVal = tgCodeDraftByUuid.get(uuid) ?? "";
      authCardHtml = `
        <p class="tg-auth-desc">请输入 Telegram App 或短信收到的登录验证码${
          tg.authState.codeType ? `（类型: ${esc(tg.authState.codeType)}）` : ""
        }。</p>
        <div class="tg-auth-form">
          <input id="tg-code-input" class="modal-input" placeholder="输入验证码..." value="${esc(codeVal)}" />
          <div class="tg-auth-actions">
            <button id="tg-submit-code-btn" class="btn primary" type="button" ${busy ? "disabled" : ""}>提交验证码</button>
          </div>
        </div>
      `;
    } else if (authKind === "waitPassword" && tg?.authState.kind === "waitPassword") {
      const pwdVal = tgPasswordDraftByUuid.get(uuid) ?? "";
      authCardHtml = `
        <p class="tg-auth-desc">该账号已开启两步验证（2FA），请输入云端密码${
          tg.authState.passwordHint ? `（提示: ${esc(tg.authState.passwordHint)}）` : ""
        }。</p>
        <div class="tg-auth-form">
          <input id="tg-password-input" class="modal-input" type="password" placeholder="输入两步验证密码..." value="${esc(pwdVal)}" />
          <div class="tg-auth-actions">
            <button id="tg-submit-password-btn" class="btn primary" type="button" ${busy ? "disabled" : ""}>提交 2FA 密码</button>
          </div>
        </div>
      `;
    }

    bodyHtml = `
      <div class="tg-auth-center">
        <div class="tg-auth-card">
          <div class="tg-auth-logo"><img src="/logos/telegram.svg" alt="Telegram" /></div>
          <h3>${esc(acc.alias || provider.name)}</h3>
          ${authCardHtml}
        </div>
      </div>
    `;
  }

  const meLabel = tg?.me
    ? `${tg.me.firstName} ${tg.me.lastName}`.trim() + (tg.me.username ? ` (@${tg.me.username})` : "")
    : acc.alias;

  return `
    <div class="tg-stage-root" data-tg-uuid="${esc(uuid)}">
      <header class="tg-stage-header">
        <div class="tg-hdr-left">
          <img src="/logos/telegram.svg" class="tg-hdr-logo" alt="TG" />
          <div class="tg-hdr-titles">
            <div class="tg-hdr-name">${esc(meLabel)}</div>
            <div class="tg-hdr-sub">
              <span class="tg-proxy-pill">${esc(proxyStatus)}</span>
              ${fpBadgeHtml}
            </div>
          </div>
        </div>
        <div class="tg-hdr-actions">
          ${
            authKind === "ready"
              ? `<button id="tg-toggle-settings-btn" class="btn ${settingsOpen ? "primary" : ""}" type="button" ${busy ? "disabled" : ""}>${
                   settingsOpen ? "返回聊天" : "账号设置"
                 }</button>
                 <button id="tg-refresh-chats-btn" class="btn" type="button" ${busy ? "disabled" : ""}>刷新会话</button>
                 <button id="tg-logout-btn" class="btn danger" type="button" ${busy ? "disabled" : ""}>退出登录</button>`
              : tg?.running
                ? `<button id="tg-stop-btn" class="btn" type="button" ${busy ? "disabled" : ""}>停止客户端</button>`
                : ""
          }
        </div>
      </header>
      ${fpDetailHtml}
      ${runtimeBannerHtml}
      ${errMsg ? `<div class="update-error-box tg-error-bar" role="alert">${esc(errMsg)}</div>` : ""}
      ${bodyHtml}
    </div>
  `;
}

export function bindTelegramStageHandlers(ctx: TelegramUiContext): void {
  const root = document.querySelector<HTMLElement>(".tg-stage-root");
  if (!root) return;
  const uuid = root.dataset.tgUuid;
  if (!uuid) return;

  const runAction = async (busyKey: string, fn: () => Promise<void>) => {
    tgErrorByUuid.delete(uuid);
    tgBusyByUuid.set(uuid, busyKey);
    ctx.rerender();
    try {
      await fn();
      await refreshTelegramAccountState(uuid, ctx);
    } catch (err) {
      tgErrorByUuid.set(uuid, String(err));
    } finally {
      tgBusyByUuid.delete(uuid);
      ctx.rerender();
    }
  };

  root.querySelector("#tg-toggle-fp-btn")?.addEventListener("click", () => {
    tgFingerprintExpandedByUuid.set(uuid, !(tgFingerprintExpandedByUuid.get(uuid) ?? false));
    ctx.rerender();
  });

  root.querySelector("#tg-fp-regen-btn")?.addEventListener("click", () => {
    void runAction("fp", async () => {
      const snap = await invoke<ManagerSnapshot>("regenerate_telegram_fingerprint", { uuid });
      ctx.onSnapshotUpdated(snap);
    });
  });

  root.querySelector("#tg-fp-save-btn")?.addEventListener("click", () => {
    const deviceModel = root.querySelector<HTMLInputElement>("#tg-fp-device")?.value.trim() || "Desktop";
    const systemVersion = root.querySelector<HTMLInputElement>("#tg-fp-sysver")?.value.trim() || "Windows 11";
    const applicationVersion = root.querySelector<HTMLInputElement>("#tg-fp-appver")?.value.trim() || "5.4.1 x64";
    const systemLanguageCode = root.querySelector<HTMLInputElement>("#tg-fp-lang")?.value.trim() || "en-US";
    const rawApiId = root.querySelector<HTMLInputElement>("#tg-fp-apiid")?.value.trim() || "";
    const apiHash = root.querySelector<HTMLInputElement>("#tg-fp-apihash")?.value.trim() || "";
    const parsedApiId = rawApiId ? Number.parseInt(rawApiId, 10) : NaN;
    const fingerprint: TelegramFingerprint = {
      deviceModel,
      systemVersion,
      applicationVersion,
      systemLanguageCode,
      apiId: Number.isFinite(parsedApiId) && parsedApiId > 0 ? parsedApiId : null,
      apiHash: apiHash || null,
      lockedAtMs: Date.now(),
    };
    void runAction("fp", async () => {
      const snap = await invoke<ManagerSnapshot>("update_telegram_fingerprint", { uuid, fingerprint });
      ctx.onSnapshotUpdated(snap);
    });
  });

  root.querySelector("#tg-install-runtime-btn")?.addEventListener("click", () => {
    void runAction("install", async () => {
      tgRuntimeStatusCache = await invoke<TdlibRuntimeStatus>("install_tdlib_runtime", { uuid });
    });
  });

  root.querySelector("#tg-start-btn")?.addEventListener("click", () => {
    void runAction("start", async () => {
      const snap = await invoke<TelegramAccountSnapshot>("start_telegram_account", { uuid });
      tgSnapshots.set(uuid, snap);
    });
  });

  root.querySelector("#tg-stop-btn")?.addEventListener("click", () => {
    void runAction("stop", async () => {
      await invoke("stop_telegram_account", { uuid });
    });
  });

  root.querySelector("#tg-logout-btn")?.addEventListener("click", () => {
    void runAction("logout", async () => {
      const snap = await invoke<ManagerSnapshot>("logout_telegram_account", { uuid });
      ctx.onSnapshotUpdated(snap);
    });
  });

  root.querySelector("#tg-toggle-settings-btn")?.addEventListener("click", () => {
    const nextOpen = !(tgSettingsOpenByUuid.get(uuid) ?? false);
    tgSettingsOpenByUuid.set(uuid, nextOpen);
    if (nextOpen) {
      void invoke("fetch_telegram_settings_data", { uuid })
        .then(() => refreshTelegramAccountState(uuid, ctx))
        .catch(() => {});
    }
    ctx.rerender();
  });

  const syncProfileDraft = () => {
    const firstName = root.querySelector<HTMLInputElement>("#tg-prof-first")?.value ?? "";
    const lastName = root.querySelector<HTMLInputElement>("#tg-prof-last")?.value ?? "";
    const username = root.querySelector<HTMLInputElement>("#tg-prof-user")?.value ?? "";
    const bio = root.querySelector<HTMLInputElement>("#tg-prof-bio")?.value ?? "";
    tgProfileDraftByUuid.set(uuid, { firstName, lastName, username, bio });
  };
  ["#tg-prof-first", "#tg-prof-last", "#tg-prof-user", "#tg-prof-bio"].forEach((sel) => {
    root.querySelector<HTMLInputElement>(sel)?.addEventListener("input", syncProfileDraft);
  });

  root.querySelector("#tg-prof-save-btn")?.addEventListener("click", () => {
    syncProfileDraft();
    const d = tgProfileDraftByUuid.get(uuid);
    if (!d) return;
    const origUsername = tgSnapshots.get(uuid)?.me?.username ?? "";
    const nextUsername = d.username.trim().replace(/^@/, "");
    const usernameArg = nextUsername && nextUsername !== origUsername ? nextUsername : null;
    void runAction("profile", async () => {
      await invoke("update_telegram_profile", {
        uuid,
        firstName: d.firstName,
        lastName: d.lastName,
        bio: d.bio,
        username: usernameArg,
      });
    });
  });

  root.querySelector("#tg-sessions-refresh-btn")?.addEventListener("click", () => {
    void runAction("sessions", async () => {
      await invoke("fetch_telegram_settings_data", { uuid });
    });
  });

  root.querySelector("#tg-sessions-term-all-btn")?.addEventListener("click", () => {
    if (!window.confirm("确定要踢出除当前设备外的所有其他登录设备吗？")) return;
    void runAction("sessions", async () => {
      await invoke("terminate_other_telegram_sessions", { uuid });
    });
  });

  root.querySelectorAll<HTMLElement>("[data-tg-term-sid]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const sessionId = btn.dataset.tgTermSid;
      if (!sessionId) return;
      if (!window.confirm("确定要踢出该登录设备吗？")) return;
      void runAction("sessions", async () => {
        await invoke("terminate_telegram_device_session", { uuid, sessionId });
      });
    });
  });

  root.querySelector("#tg-optimize-storage-btn")?.addEventListener("click", () => {
    void runAction("storage", async () => {
      await invoke("optimize_telegram_storage", { uuid });
    });
  });

  root.querySelector("#tg-refresh-chats-btn")?.addEventListener("click", () => {
    void runAction("chats", async () => {
      await invoke("load_telegram_chats", { uuid, limit: 50 });
    });
  });

  root.querySelector("#tg-request-qr-btn")?.addEventListener("click", () => {
    void runAction("qr", async () => {
      await invoke("request_telegram_qr_login", { uuid });
    });
  });

  root.querySelector("#tg-switch-phone-btn")?.addEventListener("click", () => {
    void runAction("restart", async () => {
      await invoke("stop_telegram_account", { uuid });
      const snap = await invoke<TelegramAccountSnapshot>("start_telegram_account", { uuid });
      tgSnapshots.set(uuid, snap);
    });
  });

  const phoneInput = root.querySelector<HTMLInputElement>("#tg-phone-input");
  phoneInput?.addEventListener("input", () => {
    tgPhoneDraftByUuid.set(uuid, phoneInput.value);
  });
  root.querySelector("#tg-send-phone-btn")?.addEventListener("click", () => {
    const phoneNumber = (phoneInput?.value ?? tgPhoneDraftByUuid.get(uuid) ?? "").trim();
    void runAction("phone", async () => {
      await invoke("send_telegram_phone_number", { uuid, phoneNumber });
    });
  });

  const codeInput = root.querySelector<HTMLInputElement>("#tg-code-input");
  codeInput?.addEventListener("input", () => {
    tgCodeDraftByUuid.set(uuid, codeInput.value);
  });
  root.querySelector("#tg-submit-code-btn")?.addEventListener("click", () => {
    const code = (codeInput?.value ?? tgCodeDraftByUuid.get(uuid) ?? "").trim();
    void runAction("code", async () => {
      await invoke("submit_telegram_auth_code", { uuid, code });
      tgCodeDraftByUuid.delete(uuid);
    });
  });

  const pwdInput = root.querySelector<HTMLInputElement>("#tg-password-input");
  pwdInput?.addEventListener("input", () => {
    tgPasswordDraftByUuid.set(uuid, pwdInput.value);
  });
  root.querySelector("#tg-submit-password-btn")?.addEventListener("click", () => {
    const password = pwdInput?.value ?? tgPasswordDraftByUuid.get(uuid) ?? "";
    void runAction("pwd", async () => {
      try {
        await invoke("submit_telegram_auth_password", { uuid, password });
      } finally {
        tgPasswordDraftByUuid.delete(uuid);
      }
    });
  });

  const searchInput = root.querySelector<HTMLInputElement>("#tg-chat-search");
  searchInput?.addEventListener("input", () => {
    const q = searchInput.value;
    tgSearchDraftByUuid.set(uuid, q);
    const needle = q.trim().toLowerCase();
    root.querySelectorAll<HTMLElement>(".tg-chat-item").forEach((el) => {
      const title = el.querySelector(".tg-chat-title")?.textContent?.toLowerCase() ?? "";
      el.style.display = !needle || title.includes(needle) ? "" : "none";
    });
  });

  root.querySelectorAll<HTMLElement>("[data-tg-chat-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const chatId = Number(btn.dataset.tgChatId);
      if (!Number.isFinite(chatId)) return;
      tgActiveChatByUuid.set(uuid, chatId);
      ctx.rerender();
      void invoke("get_telegram_chat_history", { uuid, chatId, limit: 40 })
        .then(() => refreshTelegramAccountState(uuid, ctx))
        .catch(() => {});
    });
  });

  root.querySelector("#tg-reload-history-btn")?.addEventListener("click", () => {
    const chatId = tgActiveChatByUuid.get(uuid);
    if (!chatId) return;
    void runAction("history", async () => {
      await invoke("get_telegram_chat_history", { uuid, chatId, limit: 50 });
    });
  });

  const msgInput = root.querySelector<HTMLTextAreaElement>("#tg-msg-input");
  msgInput?.addEventListener("input", () => {
    tgMsgDraftByUuid.set(uuid, msgInput.value);
  });
  const doSend = () => {
    const chatId = tgActiveChatByUuid.get(uuid);
    const text = (msgInput?.value ?? tgMsgDraftByUuid.get(uuid) ?? "").trim();
    if (!chatId || !text) return;
    void runAction("send", async () => {
      await invoke("send_telegram_message", { uuid, chatId, text });
      tgMsgDraftByUuid.delete(uuid);
    });
  };
  msgInput?.addEventListener("keydown", (e) => {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      doSend();
    }
  });
  root.querySelector("#tg-send-msg-btn")?.addEventListener("click", doSend);

  const scrollBox = root.querySelector<HTMLElement>("#tg-msg-scroll");
  if (scrollBox) {
    scrollBox.scrollTop = scrollBox.scrollHeight;
  }
}
