export interface ProxyGeoInfo {
  flag: string;
  code: string;
  regionZh: string;
  regionEn: string;
  cityZh?: string;
  cityEn?: string;
  shortLabel: string;
  regionLabel: string;
}

export interface IpPurityReportLike {
  ip: string;
  score: number;
  level: string;
  ipType: string;
  isNative?: boolean | null;
  isProxy: boolean;
  isVpn: boolean;
  isTor: boolean;
  isDatacenter: boolean;
  isMobile: boolean;
  fraudScore?: number | null;
  asn?: string | null;
  org?: string | null;
  isp?: string | null;
  countryCode?: string | null;
  location?: string | null;
  sources: string[];
}

export interface NetworkDiagLike {
  detectedTunIface?: string;
  physicalIface?: string;
  tunBypassStatus: string;
  systemProxyUrl?: string;
  dnsMode?: string;
  nodeEndpoint?: string;
  warnings?: string[];
}

export interface ProxyTestStageState {
  testing: boolean;
  stage: "relay" | "landing" | "exit_ip" | "done" | "error";
  testRunId?: string;
  hasRelay: boolean;
  relayLabel?: string;
  relayIp?: string;
  relayLocation?: string;
  landingLabel?: string;
  landingLocation?: string;
  targetHost?: string;
  targetLabel?: string;
  latencyMs?: number;
  exitIp?: string;
  exitLocation?: string;
  exitPurity?: IpPurityReportLike | null;
  purityLoading?: boolean;
  networkDiag?: NetworkDiagLike | null;
  failedHop?: "relay" | "landing" | null;
  ok?: boolean;
  message?: string;
}

export interface PoolTelemetryItem {
  id: string;
  label: string;
  ok?: boolean;
  latencyMs?: number;
  message?: string;
  pending?: boolean;
}

interface GeoRegionDef {
  code: string;
  flag: string;
  zh: string;
  en: string;
  keywords: RegExp;
  filterKeyZh: string;
  filterKeyEn: string;
  cities?: Array<{ re: RegExp; zh: string; en: string }>;
}

const GEO_REGIONS: GeoRegionDef[] = [
  {
    code: "HK",
    flag: "🇭🇰",
    zh: "香港",
    en: "HK",
    filterKeyZh: "香港",
    filterKeyEn: "HK",
    keywords: /香港|hong\s*kong|🇭🇰|(?<![a-zA-Z])HK(?![a-zA-Z])|(?<![a-zA-Z])HKG(?![a-zA-Z])/i,
  },
  {
    code: "TW",
    flag: "TW",
    zh: "台湾",
    en: "TW",
    filterKeyZh: "台湾",
    filterKeyEn: "TW",
    keywords: /台湾|台灣|台北|臺北|高雄|台中|taiwan|taipei|🇹🇼|(?<![a-zA-Z])TW(?![a-zA-Z])|(?<![a-zA-Z])TPE(?![a-zA-Z])/i,
    cities: [
      { re: /台北|臺北|taipei/i, zh: "台北", en: "Taipei" },
      { re: /高雄|kaohsiung/i, zh: "高雄", en: "Kaohsiung" },
      { re: /台中|臺中|taichung/i, zh: "台中", en: "Taichung" },
    ],
  },
  {
    code: "JP",
    flag: "🇯🇵",
    zh: "日本",
    en: "JP",
    filterKeyZh: "日本",
    filterKeyEn: "JP",
    keywords: /日本|东京|東京|大阪|名古屋|福冈|冲绳|札幌|japan|tokyo|osaka|nagoya|fukuoka|sapporo|🇯🇵|(?<![a-zA-Z])JP(?![a-zA-Z])|(?<![a-zA-Z])NRT(?![a-zA-Z])|(?<![a-zA-Z])HND(?![a-zA-Z])|(?<![a-zA-Z])KIX(?![a-zA-Z])/i,
    cities: [
      { re: /东京|東京|tokyo|nrt|hnd/i, zh: "东京", en: "Tokyo" },
      { re: /大阪|osaka|kix/i, zh: "大阪", en: "Osaka" },
      { re: /名古屋|nagoya/i, zh: "名古屋", en: "Nagoya" },
      { re: /福冈|fukuoka/i, zh: "福冈", en: "Fukuoka" },
    ],
  },
  {
    code: "SG",
    flag: "🇸🇬",
    zh: "新加坡",
    en: "SG",
    filterKeyZh: "新加坡",
    filterKeyEn: "SG",
    keywords: /新加坡|狮城|singapore|🇸🇬|(?<![a-zA-Z])SG(?![a-zA-Z])|(?<![a-zA-Z])SIN(?![a-zA-Z])/i,
  },
  {
    code: "US",
    flag: "🇺🇸",
    zh: "美国",
    en: "US",
    filterKeyZh: "美国",
    filterKeyEn: "US",
    keywords: /美国|美國|美西|美东|洛杉矶|硅谷|圣何塞|西雅图|纽约|布法罗|纽瓦克|锡考克斯|旧金山|弗里蒙特|圣克拉拉|芝加哥|达拉斯|迈阿密|波特兰|凤城|凤凰城|弗吉尼亚|阿什本|亚特兰大|休斯顿|丹佛|波士顿|华盛顿|拉斯维加斯|united\s*states|los\s*angeles|san\s*jose|silicon\s*valley|seattle|new\s*york|buffalo|newark|secaucus|piscataway|san\s*francisco|fremont|santa\s*clara|chicago|dallas|miami|phoenix|ashburn|portland|atlanta|houston|denver|boston|washington|las\s*vegas|california|🇺🇸|(?<![a-zA-Z])US(?![a-zA-Z])|(?<![a-zA-Z])USA(?![a-zA-Z])|(?<![a-zA-Z])LAX(?![a-zA-Z])|(?<![a-zA-Z])SJC(?![a-zA-Z])|(?<![a-zA-Z])SEA(?![a-zA-Z])|(?<![a-zA-Z])NYC(?![a-zA-Z])|(?<![a-zA-Z])EWR(?![a-zA-Z])|(?<![a-zA-Z])BUF(?![a-zA-Z])|(?<![a-zA-Z])SFO(?![a-zA-Z])/i,
    cities: [
      { re: /洛杉矶|los\s*angeles|lax/i, zh: "洛杉矶", en: "Los Angeles" },
      { re: /圣何塞|san\s*jose|sjc/i, zh: "圣何塞", en: "San Jose" },
      { re: /硅谷|silicon\s*valley/i, zh: "硅谷", en: "Silicon Valley" },
      { re: /旧金山|san\s*francisco|sfo/i, zh: "旧金山", en: "San Francisco" },
      { re: /弗里蒙特|fremont/i, zh: "弗里蒙特", en: "Fremont" },
      { re: /圣克拉拉|santa\s*clara/i, zh: "圣克拉拉", en: "Santa Clara" },
      { re: /西雅图|seattle|sea/i, zh: "西雅图", en: "Seattle" },
      { re: /纽约|new\s*york|nyc|brooklyn|manhattan|queens/i, zh: "纽约", en: "New York" },
      { re: /布法罗|水牛城|buffalo|buf/i, zh: "布法罗", en: "Buffalo" },
      { re: /纽瓦克|newark|ewr/i, zh: "纽瓦克", en: "Newark" },
      { re: /锡考克斯|secaucus/i, zh: "锡考克斯", en: "Secaucus" },
      { re: /皮斯卡塔韦|piscataway/i, zh: "皮斯卡塔韦", en: "Piscataway" },
      { re: /芝加哥|chicago/i, zh: "芝加哥", en: "Chicago" },
      { re: /达拉斯|dallas/i, zh: "达拉斯", en: "Dallas" },
      { re: /迈阿密|miami/i, zh: "迈阿密", en: "Miami" },
      { re: /凤凰城|phoenix/i, zh: "凤凰城", en: "Phoenix" },
      { re: /阿什本|ashburn|virginia/i, zh: "阿什本", en: "Ashburn" },
      { re: /波特兰|portland/i, zh: "波特兰", en: "Portland" },
      { re: /亚特兰大|atlanta/i, zh: "亚特兰大", en: "Atlanta" },
      { re: /休斯顿|houston/i, zh: "休斯顿", en: "Houston" },
      { re: /丹佛|denver/i, zh: "丹佛", en: "Denver" },
      { re: /波士顿|boston/i, zh: "波士顿", en: "Boston" },
      { re: /华盛顿|washington/i, zh: "华盛顿", en: "Washington" },
      { re: /拉斯维加斯|las\s*vegas/i, zh: "拉斯维加斯", en: "Las Vegas" },
    ],
  },
  {
    code: "KR",
    flag: "🇰🇷",
    zh: "韩国",
    en: "KR",
    filterKeyZh: "韩国",
    filterKeyEn: "KR",
    keywords: /韩国|韓國|首尔|釜山|仁川|korea|seoul|busan|incheon|🇰🇷|(?<![a-zA-Z])KR(?![a-zA-Z])|(?<![a-zA-Z])ICN(?![a-zA-Z])/i,
    cities: [
      { re: /首尔|seoul|icn/i, zh: "首尔", en: "Seoul" },
      { re: /釜山|busan/i, zh: "釜山", en: "Busan" },
    ],
  },
  {
    code: "GB",
    flag: "🇬🇧",
    zh: "英国",
    en: "UK",
    filterKeyZh: "英国",
    filterKeyEn: "UK",
    keywords: /英国|英國|伦敦|曼彻斯特|united\s*kingdom|britain|london|manchester|🇬🇧|(?<![a-zA-Z])GB(?![a-zA-Z])|(?<![a-zA-Z])UK(?![a-zA-Z])|(?<![a-zA-Z])LHR(?![a-zA-Z])/i,
    cities: [
      { re: /伦敦|london|lhr/i, zh: "伦敦", en: "London" },
      { re: /曼彻斯特|manchester/i, zh: "曼彻斯特", en: "Manchester" },
    ],
  },
  {
    code: "DE",
    flag: "🇩🇪",
    zh: "德国",
    en: "DE",
    filterKeyZh: "德国",
    filterKeyEn: "DE",
    keywords: /德国|德國|法兰克福|柏林|慕尼黑|germany|frankfurt|berlin|munich|🇩🇪|(?<![a-zA-Z])DE(?![a-zA-Z])|(?<![a-zA-Z])FRA(?![a-zA-Z])/i,
    cities: [
      { re: /法兰克福|frankfurt|fra/i, zh: "法兰克福", en: "Frankfurt" },
      { re: /柏林|berlin/i, zh: "柏林", en: "Berlin" },
      { re: /慕尼黑|munich/i, zh: "慕尼黑", en: "Munich" },
    ],
  },
  {
    code: "NL",
    flag: "🇳🇱",
    zh: "荷兰",
    en: "NL",
    filterKeyZh: "荷兰",
    filterKeyEn: "NL",
    keywords: /荷兰|荷蘭|阿姆斯特丹|netherlands|amsterdam|🇳🇱|(?<![a-zA-Z])NL(?![a-zA-Z])|(?<![a-zA-Z])AMS(?![a-zA-Z])/i,
    cities: [{ re: /阿姆斯特丹|amsterdam|ams/i, zh: "阿姆斯特丹", en: "Amsterdam" }],
  },
  {
    code: "FR",
    flag: "🇫🇷",
    zh: "法国",
    en: "FR",
    filterKeyZh: "法国",
    filterKeyEn: "FR",
    keywords: /法国|法國|巴黎|france|paris|🇫🇷|(?<![a-zA-Z])FR(?![a-zA-Z])|(?<![a-zA-Z])CDG(?![a-zA-Z])/i,
    cities: [{ re: /巴黎|paris|cdg/i, zh: "巴黎", en: "Paris" }],
  },
  {
    code: "CA",
    flag: "🇨🇦",
    zh: "加拿大",
    en: "CA",
    filterKeyZh: "加拿大",
    filterKeyEn: "CA",
    keywords: /加拿大|多伦多|温哥华|蒙特利尔|canada|toronto|vancouver|montreal|🇨🇦|(?<![a-zA-Z])CA(?![a-zA-Z])/i,
    cities: [
      { re: /多伦多|toronto/i, zh: "多伦多", en: "Toronto" },
      { re: /温哥华|vancouver/i, zh: "温哥华", en: "Vancouver" },
      { re: /蒙特利尔|montreal/i, zh: "蒙特利尔", en: "Montreal" },
    ],
  },
  {
    code: "AU",
    flag: "🇦🇺",
    zh: "澳大利亚",
    en: "AU",
    filterKeyZh: "澳",
    filterKeyEn: "AU",
    keywords: /澳大利亚|澳洲|悉尼|墨尔本|australia|sydney|melbourne|🇦🇺|(?<![a-zA-Z])AU(?![a-zA-Z])|(?<![a-zA-Z])SYD(?![a-zA-Z])/i,
    cities: [
      { re: /悉尼|sydney|syd/i, zh: "悉尼", en: "Sydney" },
      { re: /墨尔本|melbourne/i, zh: "墨尔本", en: "Melbourne" },
    ],
  },
  {
    code: "MY",
    flag: "🇲🇾",
    zh: "马来西亚",
    en: "MY",
    filterKeyZh: "马来",
    filterKeyEn: "MY",
    keywords: /马来西亚|馬來西亞|吉隆坡|malaysia|kuala\s*lumpur|🇲🇾|(?<![a-zA-Z])MY(?![a-zA-Z])/i,
    cities: [{ re: /吉隆坡|kuala\s*lumpur/i, zh: "吉隆坡", en: "KL" }],
  },
  {
    code: "TH",
    flag: "🇹🇭",
    zh: "泰国",
    en: "TH",
    filterKeyZh: "泰国",
    filterKeyEn: "TH",
    keywords: /泰国|泰國|曼谷|thailand|bangkok|🇹🇭|(?<![a-zA-Z])TH(?![a-zA-Z])/i,
    cities: [{ re: /曼谷|bangkok/i, zh: "曼谷", en: "Bangkok" }],
  },
  {
    code: "VN",
    flag: "🇻🇳",
    zh: "越南",
    en: "VN",
    filterKeyZh: "越南",
    filterKeyEn: "VN",
    keywords: /越南|河内|胡志明|vietnam|hanoi|ho\s*chi\s*minh|🇻🇳|(?<![a-zA-Z])VN(?![a-zA-Z])/i,
  },
  {
    code: "IN",
    flag: "🇮🇳",
    zh: "印度",
    en: "IN",
    filterKeyZh: "印度",
    filterKeyEn: "IN",
    keywords: /印度|孟买|新德里|班加罗尔|india|mumbai|delhi|bangalore|🇮🇳|(?<![a-zA-Z])IN(?![a-zA-Z])/i,
  },
  {
    code: "TR",
    flag: "🇹🇷",
    zh: "土耳其",
    en: "TR",
    filterKeyZh: "土耳其",
    filterKeyEn: "TR",
    keywords: /土耳其|伊斯坦布尔|turkey|istanbul|🇹🇷|(?<![a-zA-Z])TR(?![a-zA-Z])/i,
  },
  {
    code: "BR",
    flag: "🇧🇷",
    zh: "巴西",
    en: "BR",
    filterKeyZh: "巴西",
    filterKeyEn: "BR",
    keywords: /巴西|圣保罗|brazil|sao\s*paulo|🇧🇷|(?<![a-zA-Z])BR(?![a-zA-Z])/i,
  },
  {
    code: "RU",
    flag: "🇷🇺",
    zh: "俄罗斯",
    en: "RU",
    filterKeyZh: "俄罗斯",
    filterKeyEn: "RU",
    keywords: /俄罗斯|俄羅斯|莫斯科|russia|moscow|🇷🇺|(?<![a-zA-Z])RU(?![a-zA-Z])/i,
  },
  {
    code: "CH",
    flag: "🇨🇭",
    zh: "瑞士",
    en: "CH",
    filterKeyZh: "瑞士",
    filterKeyEn: "CH",
    keywords: /瑞士|苏黎世|日内瓦|switzerland|zurich|geneva|🇨🇭|(?<![a-zA-Z])CH(?![a-zA-Z])/i,
  },
  {
    code: "IE",
    flag: "🇮🇪",
    zh: "爱尔兰",
    en: "IE",
    filterKeyZh: "爱尔兰",
    filterKeyEn: "IE",
    keywords: /爱尔兰|都柏林|ireland|dublin|🇮🇪|(?<![a-zA-Z])IE(?![a-zA-Z])/i,
  },
  {
    code: "AE",
    flag: "🇦🇪",
    zh: "阿联酋",
    en: "AE",
    filterKeyZh: "迪拜",
    filterKeyEn: "AE",
    keywords: /阿联酋|迪拜|dubai|uae|abu\s*dhabi|🇦🇪|(?<![a-zA-Z])AE(?![a-zA-Z])/i,
    cities: [{ re: /迪拜|dubai/i, zh: "迪拜", en: "Dubai" }],
  },
  {
    code: "PH",
    flag: "🇵🇭",
    zh: "菲律宾",
    en: "PH",
    filterKeyZh: "菲律宾",
    filterKeyEn: "PH",
    keywords: /菲律宾|馬尼拉|马尼拉|philippines|manila|🇵🇭|(?<![a-zA-Z])PH(?![a-zA-Z])/i,
  },
  {
    code: "ID",
    flag: "🇮🇩",
    zh: "印度尼西亚",
    en: "ID",
    filterKeyZh: "印尼",
    filterKeyEn: "ID",
    keywords: /印度尼西亚|印尼|雅加达|indonesia|jakarta|🇮🇩|(?<![a-zA-Z])ID(?![a-zA-Z])/i,
  },
  {
    code: "IT",
    flag: "🇮🇹",
    zh: "意大利",
    en: "IT",
    filterKeyZh: "意大利",
    filterKeyEn: "IT",
    keywords: /意大利|米兰|罗马|italy|milan|rome|🇮🇹|(?<![a-zA-Z])IT(?![a-zA-Z])/i,
  },
  {
    code: "ES",
    flag: "🇪🇸",
    zh: "西班牙",
    en: "ES",
    filterKeyZh: "西班牙",
    filterKeyEn: "ES",
    keywords: /西班牙|马德里|巴塞罗那|spain|madrid|barcelona|🇪🇸|(?<![a-zA-Z])ES(?![a-zA-Z])/i,
  },
  {
    code: "SE",
    flag: "🇸🇪",
    zh: "瑞典",
    en: "SE",
    filterKeyZh: "瑞典",
    filterKeyEn: "SE",
    keywords: /瑞典|斯德哥尔摩|sweden|stockholm|🇸🇪|(?<![a-zA-Z])SE(?![a-zA-Z])/i,
  },
  {
    code: "PL",
    flag: "🇵🇱",
    zh: "波兰",
    en: "PL",
    filterKeyZh: "波兰",
    filterKeyEn: "PL",
    keywords: /波兰|华沙|poland|warsaw|🇵🇱|(?<![a-zA-Z])PL(?![a-zA-Z])/i,
  },
  {
    code: "AR",
    flag: "🇦🇷",
    zh: "阿根廷",
    en: "AR",
    filterKeyZh: "阿根廷",
    filterKeyEn: "AR",
    keywords: /阿根廷|布宜诺斯艾利斯|argentina|buenos\s*aires|🇦🇷|(?<![a-zA-Z])AR(?![a-zA-Z])/i,
  },
  {
    code: "CN",
    flag: "🇨🇳",
    zh: "中国",
    en: "CN",
    filterKeyZh: "中国",
    filterKeyEn: "CN",
    keywords: /中国大陆|上海|北京|广州|深圳|杭州|china|shanghai|beijing|guangzhou|shenzhen|🇨🇳|(?<![a-zA-Z])CN(?![a-zA-Z])/i,
  },
];

const GEO_BY_CODE = new Map<string, GeoRegionDef>(GEO_REGIONS.map((g) => [g.code, g]));

function escHtml(raw: string): string {
  return String(raw)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function shortenLabel(raw: string | undefined, maxLen = 18): string {
  const s = (raw ?? "").trim();
  if (!s) return "";
  return s.length > maxLen ? `${s.slice(0, maxLen - 1)}…` : s;
}

function latencyTierClass(ms?: number): "fast" | "medium" | "slow" {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return "fast";
  if (ms < 300) return "fast";
  if (ms <= 1000) return "medium";
  return "slow";
}

export function getGeoFilterKey(code: string, english = false): string {
  const def = GEO_BY_CODE.get(code);
  if (!def) return code;
  return english ? def.filterKeyEn : def.filterKeyZh;
}

function formatRegionBadge(def: GeoRegionDef, english: boolean): string {
  const name = english ? def.en : def.zh;
  if (def.flag.toUpperCase() === name.toUpperCase()) return name;
  return `${def.flag} ${name}`;
}

export function parseProxyGeo(raw: string | null | undefined, english = false): ProxyGeoInfo | null {
  const input = (raw ?? "").trim();
  if (!input) return null;

  // Format emitted by probe_proxy_exit_ip: "US · Los Angeles" or "JP"
  const dotMatch = input.match(/^([A-Z]{2})\s*(?:·|-|,)\s*(.+)$/);
  if (dotMatch) {
    const code = dotMatch[1] === "UK" ? "GB" : dotMatch[1];
    const cityRaw = dotMatch[2].trim();
    const def = GEO_BY_CODE.get(code);
    if (def) {
      const cityDef = def.cities?.find((c) => c.re.test(cityRaw));
      const cityZh = cityDef?.zh ?? cityRaw;
      const cityEn = cityDef?.en ?? cityRaw;
      const regionLabel = formatRegionBadge(def, english);
      const shortLabel = cityRaw
        ? `${regionLabel} · ${english ? cityEn : cityZh}`
        : regionLabel;
      return {
        flag: def.flag,
        code: def.code,
        regionZh: def.zh,
        regionEn: def.en,
        cityZh,
        cityEn,
        shortLabel,
        regionLabel,
      };
    }
  }

  // Exact 2-letter ISO code (e.g. "HK", "SG")
  if (/^[A-Z]{2}$/.test(input)) {
    const code = input === "UK" ? "GB" : input;
    const def = GEO_BY_CODE.get(code);
    if (def) {
      const regionLabel = formatRegionBadge(def, english);
      return {
        flag: def.flag,
        code: def.code,
        regionZh: def.zh,
        regionEn: def.en,
        shortLabel: regionLabel,
        regionLabel,
      };
    }
  }

  for (const def of GEO_REGIONS) {
    if (def.keywords.test(input)) {
      const cityDef = def.cities?.find((c) => c.re.test(input));
      const regionLabel = formatRegionBadge(def, english);
      const shortLabel = cityDef
        ? `${regionLabel} · ${english ? cityDef.en : cityDef.zh}`
        : regionLabel;
      return {
        flag: def.flag,
        code: def.code,
        regionZh: def.zh,
        regionEn: def.en,
        cityZh: cityDef?.zh,
        cityEn: cityDef?.en,
        shortLabel,
        regionLabel,
      };
    }
  }
  return null;
}

function inferFailedHop(state: ProxyTestStageState): "relay" | "landing" {
  if (state.failedHop === "relay" || state.failedHop === "landing") {
    return state.failedHop;
  }
  const msg = cleanHopFailureReason(state.message).toLowerCase();
  if (
    state.hasRelay &&
    /前置|中转|系统代理|relay|pre[- ]?proxy|system proxy|连接前置|sing-box 校验/.test(msg)
  ) {
    return "relay";
  }
  return "landing";
}

function renderHopConnector(
  status: "idle" | "active" | "ok" | "err",
  labelText: string,
  idx: number
): string {
  const gradId = `hop-grad-${idx}`;
  return `
    <div class="hop-connector is-${status}" aria-hidden="true">
      ${labelText ? `<span class="hop-connector-label">${escHtml(labelText)}</span>` : ""}
      <svg class="hop-connector-svg" viewBox="0 0 88 24" preserveAspectRatio="none">
        <defs>
          <linearGradient id="${gradId}" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="currentColor" stop-opacity="0.18" />
            <stop offset="55%" stop-color="currentColor" stop-opacity="1" />
            <stop offset="100%" stop-color="currentColor" stop-opacity="0.35" />
          </linearGradient>
        </defs>
        <path class="hop-track" d="M2 13 Q44 5 86 13" />
        <path class="hop-beam" d="M2 13 Q44 5 86 13" stroke="url(#${gradId})" />
        <circle class="hop-orb" cx="44" cy="9" r="3" />
      </svg>
      ${status === "err" ? `<span class="hop-err-mark">×</span>` : ""}
    </div>
  `;
}

function formatHopExitText(
  geo: ProxyGeoInfo | null,
  rawLoc: string | undefined,
  ip: string | undefined
): string {
  const locPart = geo
    ? geo.shortLabel
    : rawLoc?.trim()
      ? rawLoc.trim()
      : "";
  const ipPart = ip?.trim() || "";
  if (locPart && ipPart) return `${locPart} · ${ipPart}`;
  return locPart || ipPart;
}

function cleanHopFailureReason(rawMsg: string | undefined): string {
  if (!rawMsg) return "";
  const trimmed = rawMsg.trim();
  // Strip redundant route prefix like "系统代理(...) → SOCKS5(...) · " or "池「...」· ... · "
  const parts = trimmed.split(" · ").map((s) => s.trim()).filter(Boolean);
  if (parts.length > 1) {
    const first = parts[0];
    if (first.includes("→") || first.startsWith("池「") || first.startsWith("中转(")) {
      return parts.slice(1).join(" · ");
    }
  }
  return trimmed;
}

export function formatIpPurityTierLabel(level: string, english = false): string {
  switch (level) {
    case "excellent":
      return english ? "Ultra Clean" : "极纯净";
    case "good":
      return english ? "Clean" : "较纯净";
    case "medium":
      return english ? "Moderate" : "中等风险";
    default:
      return english ? "High Risk" : "高风险";
  }
}

export function formatIpPurityTypeLabel(ipType: string, english = false): string {
  switch (ipType) {
    case "residential":
      return english ? "🏠 Residential" : "🏠 住宅 ISP";
    case "mobile":
      return english ? "📱 Mobile" : "📱 移动网络";
    case "business":
      return english ? "🏢 Business" : "🏢 商业宽带";
    case "datacenter":
      return english ? "🖥 Datacenter" : "🖥 数据中心";
    default:
      return english ? "🌐 Standard" : "🌐 常规网络";
  }
}

export function renderIpPurityCardHtml(
  report: IpPurityReportLike,
  english = false,
  opts?: { compact?: boolean }
): string {
  const compact = Boolean(opts?.compact);
  const score = Math.max(0, Math.min(100, Math.round(report.score)));
  const lvl =
    report.level === "excellent" ||
    report.level === "good" ||
    report.level === "medium" ||
    report.level === "high_risk"
      ? report.level
      : score >= 90
        ? "excellent"
        : score >= 70
          ? "good"
          : score >= 40
            ? "medium"
            : "high_risk";
  const r = 24;
  const circ = 2 * Math.PI * r;
  const dashOffset = (circ * (1 - score / 100)).toFixed(2);
  const tierLabel = formatIpPurityTierLabel(lvl, english);
  const typeLabel = formatIpPurityTypeLabel(report.ipType, english);
  const nativeBadge =
    report.isNative === true
      ? `<span class="ip-purity-pill is-native">${english ? "✦ Native IP" : "✦ 原生 IP"}</span>`
      : report.isNative === false
        ? `<span class="ip-purity-pill is-broadcast">${english ? "⇄ Broadcast" : "⇄ 广播 IP"}</span>`
        : "";
  const orgText = [report.asn, report.org || report.isp].filter(Boolean).join(" · ");
  const proxyHit = report.isProxy || report.isVpn;
  const fraudVal =
    typeof report.fraudScore === "number" && Number.isFinite(report.fraudScore)
      ? `${Math.round(report.fraudScore)}/100`
      : report.fraudScore === 0
        ? "0/100"
        : english
          ? "Low"
          : "低风险";
  const fraudRisky = typeof report.fraudScore === "number" && report.fraudScore >= 40;

  return `
    <div class="ip-purity-card is-${lvl}${compact ? " is-compact" : ""}">
      <div class="ip-purity-top">
        <div class="ip-purity-ring-wrap" aria-label="${english ? `Purity score ${score} of 100` : `纯净度评分 ${score}/100`}">
          <svg class="ip-purity-ring-svg" viewBox="0 0 64 64">
            <circle class="ip-purity-ring-bg" cx="32" cy="32" r="${r}" />
            <circle class="ip-purity-ring-fg" cx="32" cy="32" r="${r}" stroke-dasharray="${circ.toFixed(2)}" stroke-dashoffset="${dashOffset}" />
          </svg>
          <div class="ip-purity-score-center">
            <span class="ip-purity-score">${score}</span>
            ${compact ? "" : `<span class="ip-purity-score-sub">/100</span>`}
          </div>
        </div>
        <div class="ip-purity-info">
          <div class="ip-purity-head-row">
            <span class="ip-purity-tier is-${lvl}">${escHtml(tierLabel)}</span>
            <span class="ip-purity-type">${escHtml(typeLabel)}</span>
            ${nativeBadge}
          </div>
          <div class="ip-purity-ip-row">
            <span class="ip-purity-ip">${escHtml(report.ip)}</span>
            ${report.sources?.length ? `<span class="ip-purity-src" title="${escHtml(report.sources.join(" / "))}">${escHtml(`${report.sources.length}${english ? " src" : "源交叉验证"}`)}</span>` : ""}
          </div>
          ${orgText ? `<div class="ip-purity-net" title="${escHtml(orgText)}">${escHtml(orgText)}</div>` : ""}
        </div>
      </div>
      <div class="ip-purity-checks">
        <span class="ip-purity-chip ${proxyHit ? "is-warn" : "is-clean"}">${proxyHit ? (english ? "⚠ Proxy/VPN" : "⚠ 代理/VPN 命中") : (english ? "✓ No Proxy/VPN" : "✓ 代理/VPN 干净")}</span>
        <span class="ip-purity-chip ${report.isTor ? "is-bad" : "is-clean"}">${report.isTor ? (english ? "⚠ Tor Exit" : "⚠ Tor 节点") : (english ? "✓ No Tor" : "✓ 非 Tor 节点")}</span>
        <span class="ip-purity-chip ${report.isDatacenter ? "is-warn" : "is-clean"}">${report.isDatacenter ? (english ? "⚠ Datacenter" : "⚠ 机房托管 IP") : (english ? "✓ Non-DC" : "✓ 非机房托管")}</span>
        <span class="ip-purity-chip ${fraudRisky ? "is-warn" : "is-clean"}">${english ? `Risk ${fraudVal}` : `欺诈风险 ${fraudVal}`}</span>
      </div>
    </div>
  `;
}

export function formatLocalHopDiagText(
  diag: NetworkDiagLike | null | undefined,
  english = false
): { text: string; tone: "ok" | "warn" | "neutral" } {
  if (!diag) {
    return { text: english ? "Device" : "当前设备", tone: "neutral" };
  }
  const phys = (diag.physicalIface ?? "").trim();
  const tun = (diag.detectedTunIface ?? "").trim();
  switch (diag.tunBypassStatus) {
    case "bypassed":
      return {
        text: english
          ? `${phys || "NIC"} · ✓Bypassed ${tun || "TUN"}`
          : `物理网卡 ${phys || "-"} · ✓已绕过 ${tun || "TUN"}`,
        tone: "ok",
      };
    case "tun_not_bypassed":
      return {
        text: english
          ? `⚠Via TUN ${tun || ""} · Not bypassed`
          : `⚠经由本机 TUN ${tun || ""} · 未绕过`,
        tone: "warn",
      };
    case "bypass_fallback":
      return {
        text: english
          ? "⚠NIC bind failed · Fallback to system route"
          : "⚠绑定物理网卡失败 · 已回退系统路由",
        tone: "warn",
      };
    case "unsupported":
      return {
        text: english ? "⚠System VPN cannot be bypassed" : "⚠系统 VPN 无法绕过",
        tone: "warn",
      };
    default:
      return {
        text: phys
          ? english
            ? `NIC ${phys}`
            : `物理网卡 ${phys}`
          : english
            ? "Device"
            : "当前设备",
        tone: "neutral",
      };
  }
}

export function renderNetworkDiagWarningsHtml(
  diag: NetworkDiagLike | null | undefined,
  _english = false
): string {
  const warnings = (diag?.warnings ?? []).filter((w) => w && w.trim().length > 0);
  if (warnings.length === 0) return "";
  return `<div class="hop-diag-warnings">${warnings
    .map((w) => `<div class="hop-diag-warn-item">⚠ ${escHtml(w)}</div>`)
    .join("")}</div>`;
}

export function renderProxyHopTraceHtml(state: ProxyTestStageState, english = false): string {
  const hasRelay = Boolean(state.hasRelay);
  const doneOk = state.stage === "done" && state.ok === true;
  const doneErr = (state.stage === "done" || state.stage === "error") && state.ok === false;
  const failedHop = doneErr ? inferFailedHop(state) : null;

  const relayGeo = parseProxyGeo(state.relayLocation || state.relayLabel, english);
  const landingGeo = parseProxyGeo(
    state.exitLocation || state.landingLocation || state.landingLabel,
    english
  );

  // Strict left-to-right connector & node states:
  // never show landing spinning blue while target is already green.
  let c1Status: "idle" | "active" | "ok" | "err" = "idle";
  let c2Status: "idle" | "active" | "ok" | "err" = "idle";
  let c3Status: "idle" | "active" | "ok" | "err" = "idle";

  let relayNodeStatus: "idle" | "active" | "ok" | "err" = "idle";
  let landingNodeStatus: "idle" | "active" | "ok" | "err" = "idle";
  let targetNodeStatus: "idle" | "active" | "ok" | "err" = "idle";

  if (hasRelay) {
    if (state.stage === "relay") {
      c1Status = "active";
      relayNodeStatus = "active";
    } else if (state.stage === "landing") {
      c1Status = "ok";
      relayNodeStatus = "ok";
      c2Status = "active";
      landingNodeStatus = "active";
    } else if (state.stage === "exit_ip") {
      c1Status = c2Status = c3Status = "ok";
      relayNodeStatus = landingNodeStatus = targetNodeStatus = "ok";
    } else if (doneOk) {
      c1Status = c2Status = c3Status = "ok";
      relayNodeStatus = landingNodeStatus = targetNodeStatus = "ok";
    } else if (doneErr) {
      if (failedHop === "relay") {
        c1Status = "err";
        relayNodeStatus = "err";
      } else {
        c1Status = "ok";
        relayNodeStatus = "ok";
        c2Status = "err";
        landingNodeStatus = "err";
      }
    }
  } else {
    if (state.stage === "landing" || state.stage === "relay") {
      c2Status = "active";
      landingNodeStatus = "active";
    } else if (state.stage === "exit_ip") {
      c2Status = c3Status = "ok";
      landingNodeStatus = targetNodeStatus = "ok";
    } else if (doneOk) {
      c2Status = c3Status = "ok";
      landingNodeStatus = targetNodeStatus = "ok";
    } else if (doneErr) {
      c2Status = "err";
      landingNodeStatus = "err";
    }
  }

  const localText = english ? "Local" : "本机";
  const localDiag = formatLocalHopDiagText(state.networkDiag, english);
  const relayTitle = english ? "Pre-Proxy" : "前置代理";
  const landingTitle = english ? "Landing" : "落地节点";
  const targetTitle = shortenLabel(state.targetLabel || state.targetHost || (english ? "Target" : "目标"), 16);

  const relaySubRaw = shortenLabel(state.relayLabel, 18);
  const landingSubRaw = shortenLabel(state.landingLabel, 18);
  const tier = latencyTierClass(state.latencyMs);
  const hasLatency = typeof state.latencyMs === "number" && state.latencyMs > 0;
  const roundedMs = hasLatency ? Math.round(state.latencyMs!) : 0;
  const latencyText =
    hasLatency && (doneOk || state.stage === "exit_ip")
      ? `${roundedMs}ms`
      : state.stage === "exit_ip"
        ? english
          ? "Geo..."
          : "查地区..."
        : state.testing && !doneOk && !doneErr
          ? "..."
          : doneErr
            ? english
              ? "Failed"
              : "失败"
            : "";

  const stageHint = doneOk
    ? ""
    : doneErr
      ? ""
      : state.stage === "relay"
        ? english
          ? "① Checking pre-proxy exit IP & region..."
          : "① 正在检测前置代理并获取其出口地区与 IP..."
        : state.stage === "landing"
          ? hasRelay
            ? english
              ? `② Pre-proxy ready, connecting to ${targetTitle} via landing node...`
              : `② 前置代理已就绪，正在通过落地节点连接 ${targetTitle}...`
            : english
              ? `Connecting to ${targetTitle} via landing node...`
              : `正在通过落地节点连接 ${targetTitle}...`
          : state.stage === "exit_ip"
            ? hasLatency
              ? english
                ? `③ Connected to ${targetTitle} (${roundedMs}ms end-to-end), resolving exit IP & region...`
                : `③ 已通过落地节点连通 ${targetTitle}（全链路 ${roundedMs}ms），正在查询落地出口 IP 与地区...`
              : english
                ? `③ Connected to ${targetTitle}, resolving exit IP & region...`
                : `③ 已通过落地节点连通 ${targetTitle}，正在查询落地出口 IP 与地区...`
            : "";

  const containerCls = [
    "proxy-hop-trace",
    state.testing ? "is-testing" : "",
    doneOk ? "is-ok" : "",
    doneErr ? "is-err" : "",
    hasRelay ? "has-relay" : "is-direct",
  ]
    .filter(Boolean)
    .join(" ");

  const relayRawLoc = state.relayLocation?.trim();
  const relayBlock = hasRelay
    ? `
      ${renderHopConnector(c1Status, english ? "① Jump" : "① 跳转", 1)}
      <div class="hop-node is-${relayNodeStatus}" data-hop="relay" title="${escHtml(state.relayLabel || "")}">
        <div class="hop-dot-wrap">
          <span class="hop-radar-ring"></span>
          <span class="hop-dot">${relayGeo ? escHtml(relayGeo.flag) : "⇄"}</span>
        </div>
        <div class="hop-title">${escHtml(relayTitle)}</div>
        ${
          relayGeo
            ? `<div class="hop-geo-pill">${escHtml(relayGeo.shortLabel)}</div>`
            : relayRawLoc
              ? `<div class="hop-geo-pill">${escHtml(shortenLabel(relayRawLoc, 16))}</div>`
              : relaySubRaw
                ? `<div class="hop-sub">${escHtml(relaySubRaw)}</div>`
                : `<div class="hop-sub">${english ? "Routing" : "中转中"}</div>`
        }
        ${
          state.relayIp
            ? `<div class="hop-ip-pill">${escHtml(state.relayIp)}</div>`
            : state.stage === "relay"
              ? `<div class="hop-sub">${english ? "Probing..." : "探测中..."}</div>`
              : ""
        }
      </div>
      ${renderHopConnector(c2Status, english ? "② Relay" : "② 落地", 2)}
    `
    : renderHopConnector(c2Status, english ? "Connect" : "直连落地", 2);

  const landingRawLoc = state.exitLocation?.trim();
  const relaySummaryText = formatHopExitText(relayGeo, state.relayLocation, state.relayIp);
  const landingSummaryText = formatHopExitText(landingGeo, state.exitLocation, state.exitIp);
  const sameExitIp =
    hasRelay &&
    Boolean(state.relayIp?.trim()) &&
    Boolean(state.exitIp?.trim()) &&
    state.relayIp!.trim() === state.exitIp!.trim();

  let footerHtml = "";
  if (stageHint) {
    footerHtml = `<div class="hop-footer-msg is-hint">${escHtml(stageHint)}</div>`;
  } else if (doneOk) {
    const pathLabel = hasRelay
      ? english
        ? "pre-proxy → landing"
        : "前置 → 落地节点"
      : english
        ? "landing node"
        : "落地节点";
    const latencyLabel = hasLatency
      ? english
        ? ` · ${hasRelay ? "E2E " : ""}${roundedMs}ms`
        : ` · ${hasRelay ? "全链路" : ""}延迟 ${roundedMs}ms`
      : "";
    const headText = english
      ? `✓ Connected to ${targetTitle} via ${pathLabel}${latencyLabel}`
      : `✓ 已通过${pathLabel}连通 ${targetTitle}${latencyLabel}`;
    footerHtml = `
      <div class="hop-footer-msg is-ok hop-summary">
        <div class="hop-summary-head">${escHtml(headText)}</div>
        <div class="hop-summary-meta">
          ${
            hasRelay
              ? `<span class="hop-summary-kv"><b>${english ? "Pre-proxy exit" : "前置出口"}：</b>${escHtml(relaySummaryText || (english ? "Unavailable" : "未获取"))}</span>`
              : ""
          }
          <span class="hop-summary-kv"><b>${english ? "Final exit" : "最终出口"}：</b>${escHtml(landingSummaryText || (english ? "Reachable, IP lookup timed out" : "节点已通，出口 IP 查询超时"))}</span>
        </div>
        ${
          sameExitIp
            ? `<div class="hop-summary-warn">${english ? "⚠ Final exit IP matches pre-proxy IP — landing node may not be taking effect." : "⚠ 最终出口 IP 与前置代理一致，落地节点可能未生效，请检查落地配置"}</div>`
            : ""
        }
      </div>
    `;
  } else if (doneErr) {
    const prefix =
      failedHop === "relay"
        ? english
          ? "✕ Pre-proxy error"
          : "✕ 前置代理异常"
        : english
          ? "✕ Landing node unavailable"
          : "✕ 落地节点不可用";
    const reason = cleanHopFailureReason(state.message);
    footerHtml = `<div class="hop-footer-msg is-err">${escHtml(reason ? `${prefix}：${reason}` : prefix)}</div>`;
  } else if (state.message) {
    footerHtml = `<div class="hop-footer-msg">${escHtml(state.message)}</div>`;
  }

  const diag = state.networkDiag;
  const endpointText = diag?.nodeEndpoint?.trim() || landingSubRaw || (english ? "Landing" : "落地节点");
  const pathSegments: string[] = [
    `${localText}(${localDiag.text})`,
  ];
  if (hasRelay) {
    pathSegments.push(relaySubRaw || relayTitle);
  }
  pathSegments.push(`${landingTitle}(${endpointText})`);
  pathSegments.push(`${targetTitle}${hasLatency ? `(${roundedMs}ms)` : ""}`);
  const fullPathLineHtml = diag
    ? `<div class="hop-path-line" title="${escHtml(pathSegments.join(" → "))}">${escHtml(pathSegments.join(" → "))}${diag.dnsMode ? ` <span class="hop-dns-tag">DNS: ${escHtml(diag.dnsMode)}</span>` : ""}</div>`
    : "";
  const diagWarningsHtml = renderNetworkDiagWarningsHtml(diag, english);

  return `
    <div class="${containerCls}" role="status" aria-live="polite">
      <div class="hop-row">
        <div class="hop-node is-ok" data-hop="local">
          <div class="hop-dot-wrap">
            <span class="hop-dot">⌘</span>
          </div>
          <div class="hop-title">${escHtml(localText)}</div>
          <div class="hop-diag-pill is-${localDiag.tone}" title="${escHtml(localDiag.text)}">${escHtml(shortenLabel(localDiag.text, 22))}</div>
        </div>
        ${relayBlock}
        <div class="hop-node is-${landingNodeStatus}" data-hop="landing" title="${escHtml(state.landingLabel || "")}">
          <div class="hop-dot-wrap">
            <span class="hop-radar-ring"></span>
            <span class="hop-dot">${landingGeo ? escHtml(landingGeo.flag) : "◎"}</span>
          </div>
          <div class="hop-title">${escHtml(landingTitle)}</div>
          ${
            landingGeo
              ? `<div class="hop-geo-pill">${escHtml(landingGeo.shortLabel)}</div>`
              : landingRawLoc
                ? `<div class="hop-geo-pill">${escHtml(shortenLabel(landingRawLoc, 16))}</div>`
                : landingSubRaw
                  ? `<div class="hop-sub">${escHtml(landingSubRaw)}</div>`
                  : `<div class="hop-sub">${english ? "Probing" : "探测中"}</div>`
          }
          ${
            state.exitIp
              ? `<div class="hop-ip-pill">${escHtml(state.exitIp)}</div>`
              : state.stage === "exit_ip"
                ? `<div class="hop-ip-pill is-pending">${english ? "Resolving IP..." : "查询地区/IP..."}</div>`
                : ""
          }
        </div>
        ${renderHopConnector(c3Status, hasRelay ? (english ? "③ Reach" : "③ 抵达") : (english ? "Probe" : "探测"), 3)}
        <div class="hop-node is-${targetNodeStatus}" data-hop="target">
          <div class="hop-dot-wrap">
            <span class="hop-dot">●</span>
          </div>
          <div class="hop-title" title="${escHtml(state.targetHost || "")}">${escHtml(targetTitle)}</div>
          ${
            latencyText
              ? `<div class="hop-latency-pill ${doneErr ? "err" : hasLatency && (doneOk || state.stage === "exit_ip") ? tier : "pending"}">${escHtml(latencyText)}</div>`
              : ""
          }
        </div>
      </div>
      ${fullPathLineHtml}
      ${diagWarningsHtml}
      ${footerHtml}
      ${
        doneOk && state.exitPurity
          ? `<div class="hop-purity-wrap">${renderIpPurityCardHtml(state.exitPurity, english)}</div>`
          : doneOk && !state.exitIp && state.purityLoading
            ? `<div class="hop-purity-loading">${english ? "Node reachable, resolving exit IP & purity in background..." : "节点已通，后台查询出口地区与纯净度…"}</div>`
            : doneOk && state.exitIp && state.purityLoading
              ? `<div class="hop-purity-loading">${english ? "Checking exit IP purity..." : "正在交叉检测出口 IP 纯净度…"}</div>`
              : ""
      }
    </div>
  `;
}

export interface PoolTelemetryStripOptions {
  testing: boolean;
  total: number;
  completed: number;
  hasRelay: boolean;
  relayLabel?: string;
  items: PoolTelemetryItem[];
  activeGeoFilter?: string;
  english?: boolean;
  networkDiag?: NetworkDiagLike | null;
}

export function renderPoolTelemetryStripHtml(opts: PoolTelemetryStripOptions): string {
  const english = Boolean(opts.english);
  const doneItems = opts.items.filter((it) => typeof it.ok === "boolean");
  const okItems = doneItems.filter((it) => it.ok && typeof it.latencyMs === "number" && it.latencyMs > 0);
  const total = Math.max(opts.total, doneItems.length);
  const completed = opts.testing
    ? Math.min(total, Math.max(opts.completed, doneItems.length))
    : total;
  const pct = total > 0 ? Math.min(100, Math.round((completed / total) * 100)) : 0;

  let champion: PoolTelemetryItem | null = null;
  for (const it of okItems) {
    if (!champion || (it.latencyMs ?? Infinity) < (champion.latencyMs ?? Infinity)) {
      champion = it;
    }
  }
  const championGeo = champion ? parseProxyGeo(champion.label, english) : null;
  const relayGeo = opts.hasRelay ? parseProxyGeo(opts.relayLabel, english) : null;

  // Group best latency by geographic region
  const regionMap = new Map<
    string,
    { code: string; flag: string; label: string; filterKey: string; bestMs: number; count: number }
  >();
  for (const it of okItems) {
    const geo = parseProxyGeo(it.label, english);
    if (!geo) continue;
    const ms = it.latencyMs ?? 0;
    const existing = regionMap.get(geo.code);
    if (!existing) {
      regionMap.set(geo.code, {
        code: geo.code,
        flag: geo.flag,
        label: english ? geo.regionEn : geo.regionZh,
        filterKey: getGeoFilterKey(geo.code, english),
        bestMs: ms,
        count: 1,
      });
    } else {
      existing.count += 1;
      if (ms < existing.bestMs) existing.bestMs = ms;
    }
  }
  const topRegions = Array.from(regionMap.values())
    .sort((a, b) => a.bestMs - b.bestMs)
    .slice(0, 6);

  const activeFilterLow = (opts.activeGeoFilter ?? "").trim().toLowerCase();
  const statusText = opts.testing
    ? english
      ? `Probing ${completed}/${total}`
      : `测速中 ${completed}/${total}`
    : english
      ? `Ready ${okItems.length}/${total}`
      : `可用 ${okItems.length}/${total}`;

  const fanoutCls = [
    "pool-telemetry-strip",
    opts.testing ? "is-testing" : "is-done",
    opts.hasRelay ? "has-relay" : "",
  ]
    .filter(Boolean)
    .join(" ");

  const poolDiag = opts.networkDiag;
  const poolLocalDiag = poolDiag ? formatLocalHopDiagText(poolDiag, english) : null;
  const poolDiagBarHtml = poolDiag
    ? `<div class="pool-diag-bar is-${poolLocalDiag?.tone ?? "neutral"}">
        <span class="pool-diag-status">${escHtml(poolLocalDiag?.text ?? "")}</span>
        ${poolDiag.dnsMode ? `<span class="pool-diag-dns">DNS: ${escHtml(poolDiag.dnsMode)}</span>` : ""}
        ${(poolDiag.warnings ?? [])
          .filter((w) => w && w.trim().length > 0)
          .map((w) => `<span class="pool-diag-warn">⚠ ${escHtml(w)}</span>`)
          .join("")}
      </div>`
    : "";

  return `
    <div class="${fanoutCls}">
      <div class="pool-telemetry-top">
        <div class="pool-fanout-wrap" aria-hidden="true">
          <span class="pool-fanout-dot is-local">⌘</span>
          ${
            opts.hasRelay
              ? `<span class="pool-fanout-link"></span><span class="pool-fanout-relay">${relayGeo ? escHtml(relayGeo.flag) : "⇄"} ${escHtml(relayGeo ? (english ? relayGeo.regionEn : relayGeo.regionZh) : (english ? "Relay" : "前置"))}</span>`
              : ""
          }
          <svg class="pool-fanout-svg" viewBox="0 0 46 26" preserveAspectRatio="none">
            <path class="fanout-ray ray-1" d="M1 13 Q20 4 45 4" />
            <path class="fanout-ray ray-2" d="M1 13 L45 13" />
            <path class="fanout-ray ray-3" d="M1 13 Q20 22 45 22" />
          </svg>
        </div>
        <div class="pool-telemetry-progress">
          <div class="pool-telemetry-meta">
            <span class="pool-telemetry-status">${escHtml(statusText)}</span>
            ${
              champion
                ? `<span class="pool-champion-pill">⚡ ${english ? "Fastest" : "最快"}: ${championGeo ? `${escHtml(championGeo.shortLabel)} · ` : `${escHtml(shortenLabel(champion.label, 14))} · `}${Math.round(champion.latencyMs ?? 0)}ms</span>`
                : opts.testing
                  ? `<span class="pool-champion-pill is-waiting">${english ? "Racing..." : "竞速探测中..."}</span>`
                  : `<span class="pool-champion-pill is-err">${english ? "No reachable node" : "暂无可用节点"}</span>`
            }
          </div>
          <div class="pool-progress-track">
            <div class="pool-progress-fill" style="width:${pct}%"></div>
          </div>
        </div>
      </div>
      ${poolDiagBarHtml}
      ${
        topRegions.length > 0
          ? `<div class="pool-geo-chips">
              ${topRegions
                .map((r) => {
                  const isAct = activeFilterLow === r.filterKey.toLowerCase();
                  const cls = latencyTierClass(r.bestMs);
                  return `<button class="pool-geo-chip ${cls}${isAct ? " active" : ""}" data-pool-geo-filter="${escHtml(r.filterKey)}" type="button" title="${english ? `Filter by ${r.label} (${r.count} ready)` : `按${r.label}筛选（${r.count} 个可用）`}">${r.flag} ${escHtml(r.label)} <b>${Math.round(r.bestMs)}ms</b></button>`;
                })
                .join("")}
            </div>`
          : ""
      }
    </div>
  `;
}
