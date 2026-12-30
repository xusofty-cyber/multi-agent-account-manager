import { escapeHtml, t, tBackend, tHtml } from "./i18n";
import type { AccountPresenceState } from "./main";
import type { AccountRecord } from "./types";

export type AccountIssueKind = "auth_expired" | "proxy_failed" | "page_error" | "quota_limited";

export type AccountIssueActionKind =
  | "relogin"
  | "switch-webview"
  | "switch-direct"
  | "retest-proxy"
  | "edit-account"
  | "reload"
  | "open-drawer"
  | "smart-switch";

export interface AccountIssueInfo {
  kind: AccountIssueKind;
  badgeText: string;
  actionKind: AccountIssueActionKind;
  actionLabel: string;
  secondaryActionKind?: AccountIssueActionKind;
  secondaryActionLabel?: string;
  detailText: string;
  severity: "error" | "warn";
}

export interface DrawerIpRiskNotice {
  count: number;
  level: string;
  tooltip: string;
}

export interface WorkbenchProxyHealth {
  ok: boolean;
  targetBlocked?: boolean;
  error?: string | null;
  message?: string | null;
}

export interface ClassifyAccountIssueParams {
  account: AccountRecord;
  presenceState: AccountPresenceState;
  pageError?: string | null;
  isProxyError?: boolean;
  proxyHealth?: WorkbenchProxyHealth | null;
  supportsDirectMode?: boolean;
  isDirectMode?: boolean;
}

const PAGE_ERROR_DETAIL_MAX = 120;

function truncateText(text: string, max: number): string {
  const clean = text.replace(/\s+/g, " ").trim();
  if (clean.length <= max) return clean;
  return `${clean.slice(0, Math.max(0, max - 1))}…`;
}

export function accountSupportsDualMode(account: AccountRecord | null | undefined): boolean {
  if (!account) return false;
  return account.providerId === "hark" || account.providerId === "muse";
}

export function isAccountNativeMode(account: AccountRecord | null | undefined): boolean {
  if (!account) return false;
  if (
    account.providerId === "xiaodou" ||
    account.providerId === "dot" ||
    account.providerId === "cue" ||
    account.providerId === "gemini" ||
    account.providerId === "pickle"
  ) {
    return true;
  }
  return accountSupportsDualMode(account) && Boolean(account.lightweightChat);
}

/**
 * 将账号异常精确归类为 4 类可操作状态之一；正常时返回 null。
 * 优先级：登录失效 -> 线路不可用 -> 页面异常 -> 额度已满。
 */
export function classifyAccountIssue(
  params: ClassifyAccountIssueParams | null | undefined
): AccountIssueInfo | null {
  if (!params || !params.account) return null;
  const { account, presenceState } = params;
  const supportsDirectMode = params.supportsDirectMode ?? accountSupportsDualMode(account);
  const isDirectMode = params.isDirectMode ?? isAccountNativeMode(account);

  // 1. 登录态失效
  if (account.authState === "logged_out" || presenceState === "offline") {
    const isMuse = account.providerId === "muse";
    const isPickle = account.providerId === "pickle";
    return {
      kind: "auth_expired",
      badgeText: t("需重登"),
      actionKind: "relogin",
      actionLabel: isMuse ? t("自动重登") : isPickle ? t("重新授权") : t("重新登录"),
      ...(supportsDirectMode && isDirectMode
        ? { secondaryActionKind: "switch-webview" as const, secondaryActionLabel: t("用网页打开") }
        : isMuse
          ? { secondaryActionKind: "reload" as const, secondaryActionLabel: t("网页重登") }
          : {}),
      detailText: isMuse
        ? t("登录态已失效，可尝试通过绑定邮箱与 2FA 自动重登或用网页刷新登录")
        : t("登录态已失效，重新登录后可继续使用"),
      severity: "error",
    };
  }

  // 2. 线路不可用（代理检测失败，或页面错误已判定为代理异常）
  const proxyHealth = params.proxyHealth ?? null;
  const pageError = (params.pageError ?? "").trim();
  if ((proxyHealth && (!proxyHealth.ok || Boolean(proxyHealth.targetBlocked))) || (params.isProxyError && pageError)) {
    const reason = (proxyHealth?.error ?? proxyHealth?.message ?? pageError ?? "").trim();
    return {
      kind: "proxy_failed",
      badgeText: t("线路异常"),
      actionKind: "retest-proxy",
      actionLabel: t("检查线路"),
      secondaryActionKind: "edit-account",
      secondaryActionLabel: t("切换线路"),
      detailText: reason ? truncateText(tBackend(reason), PAGE_ERROR_DETAIL_MAX) : t("当前代理线路无法连通目标平台"),
      severity: "error",
    };
  }

  // 3. 页面异常
  if (pageError) {
    return {
      kind: "page_error",
      badgeText: t("连接异常"),
      actionKind: "reload",
      actionLabel: t("重新加载"),
      ...(supportsDirectMode && isDirectMode
        ? { secondaryActionKind: "switch-webview" as const, secondaryActionLabel: t("用网页打开") }
        : { secondaryActionKind: "open-drawer" as const, secondaryActionLabel: t("查看诊断") }),
      detailText: truncateText(tBackend(pageError), PAGE_ERROR_DETAIL_MAX),
      severity: "error",
    };
  }

  // 4. 额度已满
  if (presenceState === "limited") {
    return {
      kind: "quota_limited",
      badgeText: t("额度已满"),
      actionKind: "smart-switch",
      actionLabel: t("智能切号"),
      detailText: t("当前账号额度已耗尽，可一键切换到同平台可用账号"),
      severity: "warn",
    };
  }

  return null;
}

function recoveryAttrs(action: AccountIssueActionKind, account: AccountRecord): string {
  return `data-recovery-action="${action}" data-recovery-provider="${escapeHtml(account.providerId)}" data-recovery-uuid="${escapeHtml(account.uuid)}"`;
}

export function renderIssueBadge(issue: AccountIssueInfo | null | undefined, cls = "wx-row-issue-badge"): string {
  if (!issue) return "";
  return `<span class="${cls} ${issue.severity}" title="${escapeHtml(issue.detailText)}">${escapeHtml(issue.badgeText)}</span>`;
}

/**
 * 嵌入 42px 顶栏（.wx-stage-header）的单行恢复胶囊，避免被原生子 WebView 遮挡。
 */
export function renderTopbarRecoveryPill(
  account: AccountRecord | null | undefined,
  issue: AccountIssueInfo | null | undefined,
  drawerOpen = false
): string {
  if (!account || !issue) return "";
  const drawerLabel =
    issue.secondaryActionKind === "open-drawer"
      ? issue.secondaryActionLabel || t("详情")
      : t("详情");
  const drawerLink =
    issue.detailText && !drawerOpen
      ? `<button class="alma-topbar-recovery-link" type="button" data-recovery-action="open-drawer" data-recovery-provider="${escapeHtml(account.providerId)}" data-recovery-uuid="${escapeHtml(account.uuid)}" title="${escapeHtml(t("展开详情面板"))}">${escapeHtml(drawerLabel)}</button>`
      : "";
  return `
    <div class="alma-topbar-recovery ${issue.severity}" data-issue-kind="${issue.kind}" role="status" aria-live="polite">
      <span class="alma-topbar-recovery-badge" title="${escapeHtml(issue.detailText)}">${escapeHtml(issue.badgeText)}</span>
      <button class="alma-topbar-recovery-btn primary" type="button" ${recoveryAttrs(issue.actionKind, account)} title="${escapeHtml(issue.detailText)}">${escapeHtml(issue.actionLabel)}</button>
      ${drawerLink}
    </div>
  `;
}

export interface DrawerRecoveryCardParams {
  account: AccountRecord;
  issue?: AccountIssueInfo | null;
  supportsDirectMode: boolean;
  isDirectMode: boolean;
  ipRisk?: DrawerIpRiskNotice | null;
}

export function getConnectionModeExplainer(isDirect: boolean): string {
  return isDirect
    ? t("原生协议直连：不加载网页、更轻更快，适合高频对话与群聊调度；遇到验证或复杂操作可随时切回网页。")
    : t("网页隔离模式：保留官方面板与完整功能，独立隔离登录态、互不串号，推荐日常使用。");
}

/**
 * 详情抽屉内的完整诊断卡 + 同出口风险提示 + 网页/原生双模式分段切换器。
 */
export function renderDrawerRecoveryCard(params: DrawerRecoveryCardParams): string {
  const { account, supportsDirectMode, isDirectMode, ipRisk } = params;
  if (!account) return "";
  const issue = params.issue ?? null;

  const issueHtml = issue
    ? `
      <div class="wx-drawer-card alma-drawer-recovery ${issue.severity}" data-issue-kind="${issue.kind}">
        <div class="wx-drawer-section-title">${tHtml("异常恢复")}</div>
        <div class="alma-drawer-recovery-badge-row">
          ${renderIssueBadge(issue, "alma-drawer-recovery-badge")}
        </div>
        <p class="alma-drawer-recovery-detail">${escapeHtml(issue.detailText)}</p>
        <div class="alma-drawer-recovery-actions">
          <button class="wx-drawer-btn primary alma-drawer-recovery-primary" type="button" ${recoveryAttrs(issue.actionKind, account)}>${escapeHtml(issue.actionLabel)}</button>
          ${issue.secondaryActionKind && issue.secondaryActionKind !== "open-drawer" ? `<button class="wx-drawer-btn alma-drawer-recovery-secondary" type="button" ${recoveryAttrs(issue.secondaryActionKind, account)}>${escapeHtml(issue.secondaryActionLabel ?? "")}</button>` : ""}
        </div>
      </div>
    `
    : "";

  const isolationHtml =
    ipRisk && ipRisk.count > 1
      ? `
      <div class="wx-drawer-card alma-drawer-isolation">
        <div class="wx-drawer-section-title">${tHtml("出口隔离提示")}</div>
        <p class="alma-drawer-recovery-detail">${escapeHtml(ipRisk.tooltip || t("检测到 {0} 个同平台账号共用同一网络出口，存在风控关联风险", ipRisk.count))}</p>
        <div class="alma-drawer-recovery-actions">
          <button class="wx-drawer-btn" type="button" ${recoveryAttrs("edit-account", account)}>${tHtml("切换代理线路")}</button>
        </div>
      </div>
    `
      : "";

  const webModeBtn = isDirectMode
    ? `<button class="alma-mode-seg-btn" type="button" aria-pressed="false" ${recoveryAttrs("switch-webview", account)}>${tHtml("网页")}</button>`
    : `<button class="alma-mode-seg-btn active" type="button" aria-pressed="true" disabled>${tHtml("网页")}</button>`;
  const directModeBtn = isDirectMode
    ? `<button class="alma-mode-seg-btn active" type="button" aria-pressed="true" disabled>${tHtml("原生")}</button>`
    : `<button class="alma-mode-seg-btn" type="button" aria-pressed="false" ${recoveryAttrs("switch-direct", account)}>${tHtml("原生")}</button>`;

  const modeHtml =
    supportsDirectMode && accountSupportsDualMode(account)
      ? `
      <div class="wx-drawer-card alma-drawer-mode">
        <div class="wx-drawer-section-title">${tHtml("连接模式")}</div>
        <div class="alma-mode-seg" role="group" aria-label="${tHtml("连接模式")}">
          ${webModeBtn}
          ${directModeBtn}
        </div>
        <p class="alma-mode-brief">${escapeHtml(getConnectionModeExplainer(isDirectMode))}</p>
      </div>
    `
      : "";

  if (!issueHtml && !isolationHtml && !modeHtml) return "";
  return `
    <div class="alma-drawer-recovery-wrap">
      ${issueHtml}
      ${isolationHtml}
      ${modeHtml}
    </div>
  `;
}

export function renderAttentionSectionHeader(count: number): string {
  return `<div class="wx-chat-section-hdr is-attention"><span>${tHtml("需关注")}</span><span class="wx-chat-section-count">${count}</span></div>`;
}

export function renderRestSectionHeader(label: string, count: number): string {
  return `<div class="wx-chat-section-hdr"><span>${escapeHtml(label)}</span><span class="wx-chat-section-count">${count}</span></div>`;
}
