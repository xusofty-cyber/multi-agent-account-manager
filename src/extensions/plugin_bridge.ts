import type {
  AccountKey,
  AccountRecord,
  ManagerSnapshot,
  PluginAccountSettingsSnapshot,
  PluginSettingOption,
  ProviderInfo,
} from "../types";

export interface PluginModalHost {
  getSnapshot(): ManagerSnapshot | null;
  setSnapshot(snap: ManagerSnapshot): void;
  getActiveModalKind(): string;
  isModalClosed(): boolean;
  setPluginModalActive(active: boolean): void;
  closeModal(): void;
  onAddAccountForPlugin(providerId: string): Promise<void>;
  t(key: string, ...args: Array<string | number>): string;
  tHtml(key: string, ...args: Array<string | number>): string;
  tBackend(msg: string): string;
  escapeHtml(raw: string): string;
  modalOverlayClass(): string;
  isMobilePlatform(platform?: string): boolean;
  render(): void;
  rerenderPreservingScroll(): void;
  syncOverlay(): void;
  showNotice(message: string): void;
  setBusy(busy: boolean): void;
  isBusy(): boolean;
  isSameKey(a?: AccountKey | null, b?: AccountKey | null): boolean;
  localizeProviderShortName(provider: ProviderInfo): string;
  importCookiesForAccount(account: AccountKey, raw: string): Promise<void>;
  logoutAccount(account: AccountKey): Promise<void>;
  setAccountLightweightChat(account: AccountKey, enabled: boolean): Promise<void>;
  openConfirmDialog?(title: string, message: string): Promise<boolean>;
}

export interface AgentPluginsBridge {
  readonly englishEntries: Record<string, string>;

  init(host: PluginModalHost): void;

  // Helpers
  pluginLoginType(provider: ProviderInfo): string;
  canSwitchPluginWebview(provider?: ProviderInfo): boolean;
  canUsePluginFingerprint(provider?: ProviderInfo): boolean;
  pluginUsesNativeStage(provider: ProviderInfo, account: AccountRecord): boolean;
  isPluginAccountInAgentMode(provider: ProviderInfo, account: AccountRecord): boolean;

  // Plugins modal
  isPluginsModalOpen(): boolean;
  isPluginsModalBusy(): boolean;
  openPluginsModal(initialTab?: "installed" | "market" | "import"): Promise<void>;
  closePluginsModal(): boolean;
  renderPluginsModal(platform: string): string;
  bindPluginsModalEvents(): void;

  // Fingerprint browser embed & actions
  showingPluginBrowser(key?: AccountKey | null): boolean;
  isPluginFpOverlayActive(): boolean;
  ensurePluginFpEnvLoaded(force?: boolean): void;
  openPluginFingerprintBrowser(
    account: AccountKey,
    stillRequested?: () => boolean
  ): Promise<boolean>;
  closePluginFpEmbed(): void;
  pluginFingerprintShortcut(provider: ProviderInfo): string;
  syncPluginFpMount(container: HTMLElement | null, account: AccountKey | null): void;
  renderPluginFpStage(account: AccountRecord, provider: ProviderInfo): string;
  renderPluginFingerprintSection(
    targetProvider: ProviderInfo | undefined,
    saving: boolean
  ): string;

  // Account settings
  loadPluginAccountSettings(providerId: string, uuid: string): Promise<PluginAccountSettingsSnapshot>;
  savePluginAccountSettings(
    providerId: string,
    uuid: string,
    values: Record<string, string>,
    clearSecrets: string[]
  ): Promise<PluginAccountSettingsSnapshot>;
  renderPluginAccountSettingsSection(input: {
    targetProvider: ProviderInfo | undefined;
    saving: boolean;
    loading: boolean;
    values: Record<string, string>;
    secretConfigured: string[];
    clearSecrets: string[];
    dynamicOptions?: Record<string, PluginSettingOption[]>;
    isMobile?: boolean;
  }): string;

  // Native direct stage / credential UI
  renderPluginHeaderButtons(provider: ProviderInfo, account?: AccountRecord): string;
  renderPluginHeaderCompactButton(provider: ProviderInfo): string;
  renderPluginDrawerButtons(provider: ProviderInfo): string;
  renderPluginStageDrawer(provider: ProviderInfo): string;
  renderPluginUnauthBody(provider: ProviderInfo, account: AccountRecord, isDesktopEnv: boolean): string;
  renderPluginLogoutButton(): string;
  renderPluginProtocolReturnButton(state: ManagerSnapshot, account: AccountRecord): string;
  bindPluginStageEvents(account: AccountRecord, provider: ProviderInfo): void;
  bindPluginModalFpEvents(account: AccountKey, provider: ProviderInfo): void;
  onDownloadProgress(payload: { percent?: number | null; message?: string }): void;
  clearCredentialDraftForAccountChange(accountKey: string): void;
}

interface LocalPluginBridgeModule {
  default?: AgentPluginsBridge;
  agentPluginsBridge?: AgentPluginsBridge;
}

const localModules = import.meta.glob<LocalPluginBridgeModule>(
  "./local/plugins/bridge.ts",
  { eager: true }
);

let loadedBridge: AgentPluginsBridge | null = null;
for (const mod of Object.values(localModules)) {
  if (mod.agentPluginsBridge) {
    loadedBridge = mod.agentPluginsBridge;
    break;
  }
  if (mod.default) {
    loadedBridge = mod.default;
    break;
  }
}

export function getAgentPluginsBridge(): AgentPluginsBridge | null {
  return loadedBridge;
}

export function hasAgentPluginsBridge(): boolean {
  return loadedBridge !== null;
}
