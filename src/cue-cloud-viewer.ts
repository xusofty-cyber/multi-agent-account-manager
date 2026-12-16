import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  ConnectionState,
  Room,
  RoomEvent,
  Track,
  type LocalParticipant,
  type RemoteParticipant,
  type RemoteTrack,
  type RemoteTrackPublication,
} from "livekit-client";

type CueScreenLiveConnection = {
  url: string;
  roomName?: string | null;
  token: string;
  viewerId: string;
  targetDeviceId: string;
  deviceId: string;
  sessionId: string;
  deviceName: string;
  expiresInSeconds?: number | null;
};

type ScreenLiveMetadata = {
  version?: number;
  controlPermission?: "granted" | "denied" | "unavailable";
  inputStatus?: string;
  platform?: string;
  virtualScreens?: { version?: number };
  screens?: Array<{ trackName?: string; isPrimary?: boolean; name?: string }>;
};

type CueRemoteParticipantMetadata = {
  screenLive?: ScreenLiveMetadata;
};

declare global {
  interface Window {
    __CUE_SCREEN_LIVE_BOOTSTRAP?: CueScreenLiveConnection;
  }
}

const VIRTUAL_SCREEN_TOPIC = "manus.screen_live.virtual_screen.v1";
const encoder = new TextEncoder();

function statusLabel(state: ConnectionState): string {
  switch (state) {
    case ConnectionState.Connected:
      return "画面已连接";
    case ConnectionState.Connecting:
      return "正在连接";
    case ConnectionState.Reconnecting:
      return "正在重连";
    case ConnectionState.SignalReconnecting:
      return "正在恢复信令";
    case ConnectionState.Disconnected:
      return "连接已断开";
    default:
      return "准备中";
  }
}

function parseMetadata(participant: RemoteParticipant): ScreenLiveMetadata | null {
  try {
    const metadata = JSON.parse(participant.metadata || "{}") as CueRemoteParticipantMetadata;
    return metadata.screenLive ?? null;
  } catch {
    return null;
  }
}

function pointerButton(button: number): "left" | "middle" | "right" | null {
  if (button === 0) return "left";
  if (button === 1) return "middle";
  if (button === 2) return "right";
  return null;
}

function keyModifiers(
  event: Pick<KeyboardEvent, "shiftKey" | "ctrlKey" | "altKey" | "metaKey">
): string[] {
  const modifiers: string[] = [];
  if (event.shiftKey) modifiers.push("shift");
  if (event.ctrlKey) modifiers.push("ctrl");
  if (event.altKey) modifiers.push("alt");
  if (event.metaKey) modifiers.push("meta");
  return modifiers;
}

function remoteKeyName(event: KeyboardEvent): string | null {
  const special: Record<string, string> = {
    Enter: "enter",
    Tab: "tab",
    Backspace: "backspace",
    Delete: "forwarddelete",
    Escape: "escape",
    ArrowLeft: "left",
    ArrowRight: "right",
    ArrowUp: "up",
    ArrowDown: "down",
    Home: "home",
    End: "end",
    PageUp: "pageup",
    PageDown: "pagedown",
    Space: "space",
  };
  if (special[event.key]) return special[event.key];
  if (/^F(?:[1-9]|1[0-2])$/.test(event.key)) return event.key.toLowerCase();
  if (/^Key[A-Z]$/.test(event.code)) return event.code.slice(3).toLowerCase();
  if (/^Digit[0-9]$/.test(event.code)) return event.code.slice(5);
  if (event.key.length === 1) return event.key.toLowerCase();
  return null;
}

function connectionFromBootstrap(): CueScreenLiveConnection | null {
  const value = window.__CUE_SCREEN_LIVE_BOOTSTRAP;
  if (!value || !value.url || !value.token || !value.targetDeviceId) return null;
  return value;
}

export async function bootstrapCueCloudViewer(): Promise<void> {
  document.body.className = "cue-cloud-body";
  document.body.innerHTML = `
    <div class="cue-cloud-app">
      <header class="cue-cloud-header">
        <div class="cue-cloud-title-wrap">
          <span id="cue-cloud-status-dot" class="cue-cloud-status-dot"></span>
          <strong id="cue-cloud-title">Cue 云电脑</strong>
          <span id="cue-cloud-status" class="cue-cloud-status">准备中</span>
        </div>
        <div class="cue-cloud-actions">
          <span id="cue-cloud-control" class="cue-cloud-control-pill">只读</span>
          <button id="cue-cloud-reconnect" class="cue-cloud-btn" type="button">重新连接</button>
          <button id="cue-cloud-fullscreen" class="cue-cloud-btn" type="button">全屏</button>
        </div>
      </header>
      <main id="cue-cloud-stage" class="cue-cloud-stage">
        <video id="cue-cloud-video" class="cue-cloud-video" autoplay playsinline></video>
        <div id="cue-cloud-overlay" class="cue-cloud-overlay" role="status">
          <div class="cue-cloud-spinner"></div>
          <div id="cue-cloud-overlay-title">正在建立安全连接…</div>
          <div id="cue-cloud-overlay-detail" class="cue-cloud-overlay-detail">首次连接可能需要几秒</div>
          <button id="cue-cloud-retry" class="cue-cloud-btn primary" type="button" hidden>重试</button>
        </div>
        <textarea id="cue-cloud-keyboard" class="cue-cloud-keyboard" aria-label="远程键盘输入"></textarea>
        <div id="cue-cloud-hint" class="cue-cloud-hint">点击画面后即可使用鼠标和键盘</div>
        <audio id="cue-cloud-audio" autoplay></audio>
      </main>
    </div>
  `;

  const title = document.querySelector<HTMLElement>("#cue-cloud-title")!;
  const stage = document.querySelector<HTMLElement>("#cue-cloud-stage")!;
  const video = document.querySelector<HTMLVideoElement>("#cue-cloud-video")!;
  const audio = document.querySelector<HTMLAudioElement>("#cue-cloud-audio")!;
  const keyboard = document.querySelector<HTMLTextAreaElement>("#cue-cloud-keyboard")!;
  const overlay = document.querySelector<HTMLElement>("#cue-cloud-overlay")!;
  const overlayTitle = document.querySelector<HTMLElement>("#cue-cloud-overlay-title")!;
  const overlayDetail = document.querySelector<HTMLElement>("#cue-cloud-overlay-detail")!;
  const status = document.querySelector<HTMLElement>("#cue-cloud-status")!;
  const statusDot = document.querySelector<HTMLElement>("#cue-cloud-status-dot")!;
  const controlPill = document.querySelector<HTMLElement>("#cue-cloud-control")!;
  const hint = document.querySelector<HTMLElement>("#cue-cloud-hint")!;
  const retryButton = document.querySelector<HTMLButtonElement>("#cue-cloud-retry")!;
  const reconnectButton = document.querySelector<HTMLButtonElement>("#cue-cloud-reconnect")!;
  const fullscreenButton = document.querySelector<HTMLButtonElement>("#cue-cloud-fullscreen")!;

  const initial = connectionFromBootstrap();
  const uuid = new URLSearchParams(location.search).get("uuid") ?? "";
  let connection = initial;
  let room: Room | null = null;
  let publisherIdentity = initial ? `desktop-${initial.targetDeviceId}` : "";
  let activePublication: RemoteTrackPublication | null = null;
  let attachedTrack: RemoteTrack | null = null;
  let activeTrackName = "";
  let requestedVirtualScreen = false;
  let requestedNativeScreen = false;
  let keepTimer: number | null = null;
  let reconnectInFlight = false;
  let disposed = false;
  let lastMoveAt = 0;

  const setConnectionStatus = (text: string, state: "idle" | "ok" | "warn" | "error") => {
    status.textContent = text;
    statusDot.dataset.state = state;
  };

  const showLoading = (headline: string, detail: string) => {
    overlay.hidden = false;
    overlay.dataset.kind = "loading";
    overlayTitle.textContent = headline;
    overlayDetail.textContent = detail;
    retryButton.hidden = true;
  };

  const showError = (headline: string, detail: string) => {
    overlay.hidden = false;
    overlay.dataset.kind = "error";
    overlayTitle.textContent = headline;
    overlayDetail.textContent = detail;
    retryButton.hidden = false;
    setConnectionStatus("连接失败", "error");
  };

  const hideOverlay = () => {
    overlay.hidden = true;
  };

  const updateTitle = () => {
    const name = connection?.deviceName?.trim() || "Cue 云电脑";
    title.textContent = name;
    document.title = name;
    void getCurrentWindow().setTitle(name).catch(() => {});
  };

  const currentPublisher = (): RemoteParticipant | undefined =>
    publisherIdentity ? room?.remoteParticipants.get(publisherIdentity) : undefined;

  const updateControlState = () => {
    const metadata = currentPublisher() ? parseMetadata(currentPublisher()!) : null;
    const permission = metadata?.controlPermission;
    const inputAvailable = metadata?.inputStatus && metadata.inputStatus !== "injector_unavailable";
    const canControl = permission !== "denied" && permission !== "unavailable" && inputAvailable !== false;
    controlPill.textContent = canControl ? "可控制" : "只读";
    controlPill.dataset.mode = canControl ? "control" : "view";
    hint.textContent = canControl
      ? "点击画面后可发送鼠标和键盘操作，快捷键会传递到云电脑"
      : "当前账号对该电脑只有查看权限";
  };

  const canPublishInput = (local: LocalParticipant | null): boolean => {
    if (!room || room.state !== ConnectionState.Connected || !local) return false;
    return local.permissions?.canPublishData !== false;
  };

  const publishJson = async (
    payload: unknown,
    options?: { topic?: string; reliable?: boolean }
  ): Promise<void> => {
    const participant = currentPublisher();
    const local = room?.localParticipant ?? null;
    if (!participant || !canPublishInput(local)) return;
    await local!.publishData(encoder.encode(JSON.stringify(payload)), {
      reliable: options?.reliable ?? true,
      destinationIdentities: [participant.identity],
      ...(options?.topic ? { topic: options.topic } : {}),
    });
  };

  const detachCurrentTrack = () => {
    if (!attachedTrack) return;
    try {
      attachedTrack.detach(video);
    } catch {
      // Track may already be detached by LiveKit during reconnect.
    }
    attachedTrack = null;
  };

  const attachVideoTrack = (track: RemoteTrack, publication: RemoteTrackPublication) => {
    if (attachedTrack === track && activePublication === publication) return;
    detachCurrentTrack();
    attachedTrack = track;
    activePublication = publication;
    activeTrackName = publication.trackName;
    track.attach(video);
    video.play().then(hideOverlay).catch(() => {
      showLoading("画面已到达", "点击画面以开始播放");
    });
  };

  const findScreenTrack = (): { track: RemoteTrack; publication: RemoteTrackPublication } | null => {
    const participant = currentPublisher();
    if (!participant) return null;
    const publications = Array.from(participant.trackPublications.values());
    const preferred = activeTrackName
      ? publications.find((publication) => publication.trackName === activeTrackName)
      : undefined;
    const candidates = [
      preferred,
      ...publications.sort((left, right) => left.trackName.localeCompare(right.trackName)),
    ].filter((publication): publication is RemoteTrackPublication => Boolean(publication));
    for (const publication of candidates) {
      if (
        publication.source === Track.Source.ScreenShare &&
        publication.track?.kind === Track.Kind.Video &&
        !publication.isMuted
      ) {
        return { track: publication.track as RemoteTrack, publication };
      }
    }
    return null;
  };

  const attachBestTrack = () => {
    const candidate = findScreenTrack();
    if (candidate) attachVideoTrack(candidate.track, candidate.publication);
  };

  const requestScreen = async (force = false) => {
    if (!room || room.state !== ConnectionState.Connected) return;
    const participant = currentPublisher();
    if (!participant) return;
    const metadata = parseMetadata(participant);
    const virtual = metadata?.virtualScreens?.version === 1;
    if (!force && (virtual ? requestedVirtualScreen : requestedNativeScreen)) return;

    await publishJson({ type: "request_screens" });
    if (virtual) {
      requestedVirtualScreen = true;
      const rect = stage.getBoundingClientRect();
      const width = Math.min(4096, Math.max(200, Math.round(rect.width)));
      const height = Math.min(4096, Math.max(200, Math.round(rect.height)));
      await publishJson(
        { type: "open", width, height },
        { topic: VIRTUAL_SCREEN_TOPIC }
      );
    } else {
      requestedNativeScreen = true;
      const firstScreen =
        metadata?.screens?.find((screen) => screen.isPrimary)?.trackName ?? "screen:0";
      await publishJson({ type: "select_screen", track: firstScreen });
    }
    attachBestTrack();
  };

  const requestVirtualResize = async () => {
    if (!room || room.state !== ConnectionState.Connected || !requestedVirtualScreen) return;
    const rect = stage.getBoundingClientRect();
    const width = Math.min(4096, Math.max(200, Math.round(rect.width)));
    const height = Math.min(4096, Math.max(200, Math.round(rect.height)));
    await publishJson({ type: "open", width, height }, { topic: VIRTUAL_SCREEN_TOPIC });
  };

  const onDataReceived = (
    payload: Uint8Array,
    participant?: RemoteParticipant,
    _kind?: unknown,
    topic?: string
  ) => {
    if (!participant || participant.identity !== publisherIdentity) return;
    let message: Record<string, unknown> | null = null;
    try {
      message = JSON.parse(new TextDecoder().decode(payload)) as Record<string, unknown>;
    } catch {
      return;
    }
    if (topic === VIRTUAL_SCREEN_TOPIC) {
      if (message.type === "opened" && typeof message.trackName === "string") {
        activeTrackName = message.trackName;
        attachBestTrack();
      } else if (message.type === "preempted") {
        showError("当前虚拟屏幕正在被其他窗口使用", "关闭另一处远程桌面视图后重试");
      } else if (message.type === "error") {
        showError("无法打开虚拟屏幕", String(message.code ?? "未知错误"));
      }
    }
  };

  const refreshRemote = () => {
    const participant = currentPublisher();
    if (!participant) return;
    updateControlState();
    attachBestTrack();
    void requestScreen();
  };

  const ensureKeepalive = () => {
    if (keepTimer !== null) window.clearInterval(keepTimer);
    keepTimer = null;
    if (!connection?.viewerId || !uuid) return;
    const tick = async () => {
      if (!connection?.viewerId || disposed) return;
      try {
        await invoke("keep_cue_screen_live", {
          uuid,
          targetDeviceId: connection.targetDeviceId,
          viewerId: connection.viewerId,
          sessionId: connection.sessionId,
        });
      } catch {
        // The reconnect action is available when the session can no longer be renewed.
      }
    };
    keepTimer = window.setInterval(() => void tick(), 45_000);
  };

  const disconnect = async () => {
    if (keepTimer !== null) window.clearInterval(keepTimer);
    keepTimer = null;
    detachCurrentTrack();
    if (!room) return;
    const oldRoom = room;
    room = null;
    await oldRoom.disconnect().catch(() => {});
  };

  const connect = async (next: CueScreenLiveConnection | null) => {
    if (!next) {
      showError("未收到云电脑连接信息", "请返回 Agent 信息后重新打开");
      return;
    }
    connection = next;
    publisherIdentity = `desktop-${next.targetDeviceId}`;
    requestedVirtualScreen = false;
    requestedNativeScreen = false;
    activeTrackName = "";
    updateTitle();
    showLoading("正在建立安全连接…", "正在申请临时实时桌面会话");
    setConnectionStatus("正在连接", "warn");
    await disconnect();
    const nextRoom = new Room({ adaptiveStream: false });
    room = nextRoom;
    nextRoom.on(RoomEvent.ConnectionStateChanged, (state) => {
      if (room !== nextRoom) return;
      setConnectionStatus(
        statusLabel(state),
        state === ConnectionState.Connected
          ? "ok"
          : state === ConnectionState.Disconnected
            ? "error"
            : "warn"
      );
      if (state === ConnectionState.Connected) refreshRemote();
    });
    nextRoom.on(RoomEvent.ParticipantConnected, (participant) => {
      if (room !== nextRoom || participant.identity !== publisherIdentity) return;
      refreshRemote();
    });
    nextRoom.on(RoomEvent.ParticipantMetadataChanged, () => {
      if (room === nextRoom) refreshRemote();
    });
    nextRoom.on(RoomEvent.TrackPublished, (publication, participant) => {
      if (room !== nextRoom || participant.identity !== publisherIdentity) return;
      publication.setSubscribed(true);
      refreshRemote();
    });
    nextRoom.on(RoomEvent.TrackSubscribed, (track: RemoteTrack, publication, participant) => {
      if (room !== nextRoom || participant.identity !== publisherIdentity) return;
      if (track.kind === Track.Kind.Video && publication.source === Track.Source.ScreenShare) {
        attachVideoTrack(track, publication);
      } else if (track.kind === Track.Kind.Audio) {
        track.attach(audio);
        audio.play().catch(() => {});
      }
    });
    nextRoom.on(RoomEvent.DataReceived, onDataReceived);
    nextRoom.on(RoomEvent.Reconnected, () => {
      if (room === nextRoom) {
        refreshRemote();
        void requestScreen(true);
      }
    });
    nextRoom.on(RoomEvent.Disconnected, () => {
      if (room === nextRoom) {
        showError("云电脑连接已断开", "点击重试重新建立实时桌面会话");
      }
    });
    try {
      await nextRoom.connect(next.url, next.token);
      updateControlState();
      refreshRemote();
      ensureKeepalive();
    } catch (error) {
      showError("无法连接云电脑", String(error));
    }
  };

  const reconnect = async () => {
    if (reconnectInFlight || !connection) return;
    reconnectInFlight = true;
    reconnectButton.disabled = true;
    retryButton.disabled = true;
    try {
      const updated = await invoke<CueScreenLiveConnection>("restart_cue_screen_live", {
        uuid,
        deviceId: connection.deviceId,
        deviceName: connection.deviceName,
        sessionId: connection.sessionId,
      });
      await connect(updated);
    } catch (error) {
      showError("重新连接失败", String(error));
    } finally {
      reconnectInFlight = false;
      reconnectButton.disabled = false;
      retryButton.disabled = false;
    }
  };

  const videoContentRect = (): DOMRect | null => {
    const box = video.getBoundingClientRect();
    if (!video.videoWidth || !video.videoHeight || box.width <= 0 || box.height <= 0) return null;
    const scale = Math.min(box.width / video.videoWidth, box.height / video.videoHeight);
    const width = video.videoWidth * scale;
    const height = video.videoHeight * scale;
    return new DOMRect(
      box.left + (box.width - width) / 2,
      box.top + (box.height - height) / 2,
      width,
      height
    );
  };

  const normalizedPoint = (event: PointerEvent): { x: number; y: number } | null => {
    const rect = videoContentRect();
    if (!rect) return null;
    const x = (event.clientX - rect.left) / rect.width;
    const y = (event.clientY - rect.top) / rect.height;
    if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || x > 1 || y < 0 || y > 1) return null;
    return { x: Math.max(0, Math.min(1 - Number.EPSILON, x)), y: Math.max(0, Math.min(1 - Number.EPSILON, y)) };
  };

  video.addEventListener("pointerdown", (event) => {
    const point = normalizedPoint(event);
    const button = pointerButton(event.button);
    if (!point || !button || !activeTrackName) return;
    event.preventDefault();
    keyboard.focus({ preventScroll: true });
    video.setPointerCapture(event.pointerId);
    void publishJson({
      type: "mouse_down",
      btn: button,
      track: activeTrackName,
      ...point,
      mods: keyModifiers(event),
    });
  });

  video.addEventListener("pointermove", (event) => {
    if (event.pointerType === "touch" || !activeTrackName) return;
    const point = normalizedPoint(event);
    if (!point) return;
    event.preventDefault();
    const now = performance.now();
    if (now - lastMoveAt < 16) return;
    lastMoveAt = now;
    void publishJson(
      { type: "move_abs", track: activeTrackName, ...point, mods: keyModifiers(event) },
      { reliable: false }
    );
  });

  video.addEventListener("pointerup", (event) => {
    const button = pointerButton(event.button);
    if (!button) return;
    event.preventDefault();
    void publishJson({ type: "mouse_up", btn: button, mods: keyModifiers(event) });
    if (video.hasPointerCapture(event.pointerId)) video.releasePointerCapture(event.pointerId);
  });

  video.addEventListener(
    "wheel",
    (event) => {
      if (!activeTrackName) return;
      const rect = videoContentRect();
      if (!rect) return;
      event.preventDefault();
      const xScale = event.deltaMode === WheelEvent.DOM_DELTA_LINE ? 16 : 1;
      const yScale = event.deltaMode === WheelEvent.DOM_DELTA_LINE ? 16 : 1;
      const dx = Math.max(-1, Math.min(1, (-event.deltaX * xScale) / rect.width));
      const dy = Math.max(-1, Math.min(1, (-event.deltaY * yScale) / rect.height));
      void publishJson(
        { type: "scroll", dx, dy, mods: keyModifiers(event) },
        { reliable: false }
      );
    },
    { passive: false }
  );

  keyboard.addEventListener("keydown", (event) => {
    if (event.isComposing || event.key === "Process") return;
    const modifierOnly = ["Shift", "Control", "Alt", "Meta"].includes(event.key);
    const shortcut = event.ctrlKey || event.metaKey || event.altKey;
    const controlKey = [
      "Enter",
      "Tab",
      "Backspace",
      "Delete",
      "Escape",
      "ArrowLeft",
      "ArrowRight",
      "ArrowUp",
      "ArrowDown",
      "Home",
      "End",
      "PageUp",
      "PageDown",
      " ",
    ].includes(event.key) || /^F(?:[1-9]|1[0-2])$/.test(event.key);
    if (modifierOnly || (!shortcut && !controlKey)) return;
    const name = remoteKeyName(event);
    if (!name) return;
    event.preventDefault();
    void publishJson({ type: "key", name, down: true, mods: keyModifiers(event) });
  });

  keyboard.addEventListener("keyup", (event) => {
    const modifierOnly = ["Shift", "Control", "Alt", "Meta"].includes(event.key);
    const shortcut = event.ctrlKey || event.metaKey || event.altKey;
    if (modifierOnly || (!shortcut && event.key.length === 1 && event.key !== " ")) return;
    const name = remoteKeyName(event);
    if (!name) return;
    void publishJson({ type: "key", name, down: false, mods: [] });
  });

  let composing = false;
  keyboard.addEventListener("compositionstart", () => {
    composing = true;
  });
  keyboard.addEventListener("compositionend", (event) => {
    composing = false;
    if (event.data) void publishJson({ type: "text", text: event.data });
    keyboard.value = "";
  });
  keyboard.addEventListener("input", (event) => {
    if (composing) return;
    const input = event as InputEvent;
    if (input.data) void publishJson({ type: "text", text: input.data });
    keyboard.value = "";
  });
  keyboard.addEventListener("paste", (event) => {
    event.preventDefault();
    const text = event.clipboardData?.getData("text/plain");
    if (text) void publishJson({ type: "text", text });
  });

  const resizeObserver = new ResizeObserver(() => void requestVirtualResize());
  resizeObserver.observe(stage);

  retryButton.addEventListener("click", () => void reconnect());
  reconnectButton.addEventListener("click", () => void reconnect());
  fullscreenButton.addEventListener("click", () => {
    if (document.fullscreenElement) {
      void document.exitFullscreen();
    } else {
      void document.documentElement.requestFullscreen().catch(() => {});
    }
  });
  document.addEventListener("fullscreenchange", () => {
    fullscreenButton.textContent = document.fullscreenElement ? "退出全屏" : "全屏";
    void requestVirtualResize();
  });
  window.addEventListener("beforeunload", () => {
    disposed = true;
    if (!connection?.viewerId || !uuid) return;
    void invoke("stop_cue_screen_live", {
      uuid,
      targetDeviceId: connection.targetDeviceId,
      viewerId: connection.viewerId,
      sessionId: connection.sessionId,
    });
  });

  updateTitle();
  await connect(connection);
}
