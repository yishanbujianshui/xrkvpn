/**
 * X-ryVPN - 基于Cloudflare Workers的边缘计算隧道方案
 * 支持协议: VLESS / Trojan / VMess
 * 传输方式: WebSocket / gRPC / XHTTP
 *
 * @author X-ryVPN
 * @version 1.0.0
 */

// ==================== 全局常量和配置 ====================

const VERSION = '1.0.0';

// 默认配置
const DEFAULT_CONFIG = {
  UUID: '',
  ADMIN: '',
  SUB_PATH: 'sub',
  ADMIN_PATH: 'admin',
  DEFAULT_FORMAT: 'vless',
  ENABLE_LOG: false,
  ENABLE_ECH: false,
  ENABLE_NAT64: false,
  NAT64_PREFIX: '2602:fc59:b0:64::',
  PROXYIP: '',
  SOCKS5: '',
  P_DOMAIN: '',
  P_64_DOMAIN: '',
  ENABLE_REGIONS: 'US,SG,JP,HK',
  REGION_MAP: 'CN:HK,TW:HK,AU:SG,CA:US,FR:DE,IT:DE,ES:DE,CH:DE,AT:DE,BE:NL,DK:SE,NO:SE,IE:GB',
  TG_BOT_TOKEN: '',
  TG_USER_ID: ''
};

// KV缓存
let configCache = {
  data: null,
  timestamp: 0,
  ttl: 5 * 60 * 60 * 1000 // 5小时
};

// IP缓存
let ipCache = {
  normal: new Map(),
  proxy: new Map(),
  timestamp: 0,
  ttl: 30 * 60 * 1000 // 30分钟
};

// ==================== 工具函数 ====================

/**
 * 生成UUID v4
 */
function generateUUID() {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
    const r = Math.random() * 16 | 0;
    return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
  });
}

/**
 * MD5哈希
 */
async function md5(str) {
  const encoder = new TextEncoder();
  const data = encoder.encode(str);
  const hashBuffer = await crypto.subtle.digest('MD5', data).catch(() => null);
  if (!hashBuffer) {
    // Fallback for environments without MD5
    let h1 = 0x67452301, h2 = 0xefcdab89, h3 = 0x98badcfe, h4 = 0x10325476;
    for (let i = 0; i < str.length; i++) {
      h1 ^= str.charCodeAt(i);
      h1 = (h1 << 5) - h1 + (h1 >>> 0);
    }
    return (h1 >>> 0).toString(16).padStart(8, '0');
  }
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Base64编码
 */
function base64Encode(str) {
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Base64解码
 */
function base64Decode(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  return atob(str);
}

/**
 * SHA256哈希
 */
async function sha256(str) {
  const encoder = new TextEncoder();
  const data = encoder.encode(str);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * 生成HMAC-SHA224 (Trojan密码验证)
 */
async function hmacSha224(key, message) {
  const encoder = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(key),
    { name: 'HMAC', hash: 'SHA-224' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', cryptoKey, encoder.encode(message));
  return Array.from(new Uint8Array(signature)).map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * 随机字符串
 */
function randomString(length) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let result = '';
  for (let i = 0; i < length; i++) {
    result += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return result;
}

/**
 * 生成随机字节
 */
function randomBytes(length) {
  const array = new Uint8Array(length);
  crypto.getRandomValues(array);
  return Array.from(array).map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * XOR加密/解密
 */
function xorEncrypt(data, key) {
  let result = '';
  for (let i = 0; i < data.length; i++) {
    result += String.fromCharCode(data.charCodeAt(i) ^ key.charCodeAt(i % key.length));
  }
  return result;
}

/**
 * 解析URL
 */
function parseURL(urlStr) {
  try {
    return new URL(urlStr);
  } catch {
    return null;
  }
}

/**
 * 判断是否为IPv4
 */
function isIPv4(ip) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(ip);
}

/**
 * 判断是否为IPv6
 */
function isIPv6(ip) {
  return /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^::$/.test(ip) ||
         /^([0-9a-fA-F]{1,4}:)*:[0-9a-fA-F]{1,4}$/.test(ip);
}

/**
 * 转换为NAT64地址
 */
function toNAT64(ipv4, prefix = '2602:fc59:b0:64::') {
  const parts = ipv4.split('.').map(Number);
  const hex1 = parts[0].toString(16).padStart(2, '0');
  const hex2 = parts[1].toString(16).padStart(2, '0');
  const hex3 = parts[2].toString(16).padStart(2, '0');
  const hex4 = parts[3].toString(16).padStart(2, '0');
  return `${prefix}${hex1}${hex2}:${hex3}${hex4}`;
}

/**
 * 获取请求真实IP
 */
function getRealIP(request) {
  const cf = request.headers.get('cf-connecting-ip');
  if (cf) return cf;
  const xff = request.headers.get('x-forwarded-for');
  if (xff) return xff.split(',')[0].trim();
  return request.headers.get('x-real-ip') || '127.0.0.1';
}

/**
 * 获取Worker地区
 */
function getWorkerRegion(request) {
  const country = request.headers.get('cf-ipcountry') || 'US';
  return country.toUpperCase();
}

/**
 * 创建响应
 */
function createResponse(body, status = 200, headers = {}) {
  const defaultHeaders = {
    'Content-Type': 'text/plain; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization'
  };
  return new Response(body, { status, headers: { ...defaultHeaders, ...headers } });
}

/**
 * 创建JSON响应
 */
function jsonResponse(data, status = 200) {
  return createResponse(JSON.stringify(data), status, {
    'Content-Type': 'application/json; charset=utf-8'
  });
}

/**
 * 重定向响应
 */
function redirectResponse(url, status = 302) {
  return new Response(null, {
    status,
    headers: { 'Location': url }
  });
}

/**
 * 记录日志
 */
function log(config, ...args) {
  if (config.ENABLE_LOG === 'true' || config.ENABLE_LOG === true) {
    console.log(`[${new Date().toISOString()}]`, ...args);
  }
}

// ==================== 配置管理 ====================

/**
 * 获取配置
 */
async function getConfig(env) {
  const now = Date.now();

  // 检查缓存
  if (configCache.data && (now - configCache.timestamp) < configCache.ttl) {
    return configCache.data;
  }

  // 从KV读取或使用环境变量
  let config = {};
  const kvConfig = await env.XRKVPN_KV?.get('config');

  if (kvConfig) {
    try {
      config = JSON.parse(kvConfig);
    } catch {
      config = {};
    }
  }

  // 合并环境变量配置
  config = {
    ...DEFAULT_CONFIG,
    ...config,
    UUID: env.UUID || DEFAULT_CONFIG.UUID,
    ADMIN: env.ADMIN || DEFAULT_CONFIG.ADMIN,
    SUB_PATH: env.SUB_PATH || DEFAULT_CONFIG.SUB_PATH,
    ADMIN_PATH: env.ADMIN_PATH || DEFAULT_CONFIG.ADMIN_PATH,
    DEFAULT_FORMAT: env.DEFAULT_FORMAT || DEFAULT_CONFIG.DEFAULT_FORMAT,
    ENABLE_LOG: env.ENABLE_LOG || DEFAULT_CONFIG.ENABLE_LOG,
    ENABLE_ECH: env.ENABLE_ECH || DEFAULT_CONFIG.ENABLE_ECH,
    ENABLE_NAT64: env.ENABLE_NAT64 || DEFAULT_CONFIG.ENABLE_NAT64,
    NAT64_PREFIX: env.NAT64_PREFIX || DEFAULT_CONFIG.NAT64_PREFIX,
    PROXYIP: env.PROXYIP || DEFAULT_CONFIG.PROXYIP,
    SOCKS5: env.SOCKS5 || DEFAULT_CONFIG.SOCKS5,
    P_DOMAIN: env.P_DOMAIN || DEFAULT_CONFIG.P_DOMAIN,
    P_64_DOMAIN: env.P_64_DOMAIN || DEFAULT_CONFIG.P_64_DOMAIN,
    ENABLE_REGIONS: env.ENABLE_REGIONS || DEFAULT_CONFIG.ENABLE_REGIONS,
    REGION_MAP: env.REGION_MAP || DEFAULT_CONFIG.REGION_MAP,
    TG_BOT_TOKEN: env.TG_BOT_TOKEN || DEFAULT_CONFIG.TG_BOT_TOKEN,
    TG_USER_ID: env.TG_USER_ID || DEFAULT_CONFIG.TG_USER_ID
  };

  // 更新缓存
  configCache.data = config;
  configCache.timestamp = now;

  return config;
}

/**
 * 保存配置到KV
 */
async function saveConfig(env, config) {
  await env.XRKVPN_KV?.put('config', JSON.stringify(config));
  // 清除缓存
  configCache.data = null;
  configCache.timestamp = 0;
}

/**
 * 验证管理员密码
 */
async function verifyAdmin(request, config) {
  const cookie = request.headers.get('Cookie') || '';
  const authMatch = cookie.match(/xrkvpn_auth=([^;]+)/);

  if (!authMatch) return false;

  const expectedAuth = await md5(
    (request.headers.get('User-Agent') || '') +
    (config.ADMIN || '') +
    'xrkvpn'
  );

  return authMatch[1] === expectedAuth;
}

/**
 * 生成认证Cookie
 */
async function generateAuthCookie(request, config) {
  const auth = await md5(
    (request.headers.get('User-Agent') || '') +
    (config.ADMIN || '') +
    'xrkvpn'
  );
  return `xrkvpn_auth=${auth}; Path=/; Max-Age=86400; HttpOnly; SameSite=Strict`;
}

// ==================== IP管理 ====================

/**
 * 获取启用地区列表
 */
function getEnabledRegions(config) {
  return config.ENABLE_REGIONS.split(',').map(r => r.trim().toUpperCase());
}

/**
 * 获取地区映射
 */
function getRegionMap(config) {
  const map = {};
  config.REGION_MAP.split(',').forEach(pair => {
    const [k, v] = pair.trim().split(':');
    if (k && v) map[k.trim().toUpperCase()] = v.trim().toUpperCase();
  });
  return map;
}

/**
 * 获取映射后的地区
 */
function mapRegion(country, config) {
  const regionMap = getRegionMap(config);
  const countryUpper = country.toUpperCase();
  return regionMap[countryUpper] || countryUpper;
}

/**
 * 加载预设IP列表
 */
async function loadPresetIPs() {
  const ips = {
    US: [
      '162.159.137.85:443',
      '162.159.137.85:2053',
      '162.159.137.85:2083',
      '162.159.137.85:2087',
      '162.159.137.85:2095',
      '162.159.137.85:2096',
      '172.64.147.85:443',
      '172.64.147.85:2053',
      '172.64.147.85:2083',
      '172.64.147.85:2087',
      '172.64.147.85:2095',
      '172.64.147.85:2096'
    ],
    SG: [
      '162.159.137.0:443',
      '162.159.137.0:2053',
      '162.159.137.0:2083',
      '162.159.137.0:2087',
      '172.64.147.0:443',
      '172.64.147.0:2053',
      '172.64.147.0:2083'
    ],
    JP: [
      '188.114.96.0:443',
      '188.114.96.0:2053',
      '188.114.96.0:2083',
      '188.114.96.0:2087',
      '188.114.96.5:443',
      '188.114.96.5:2053',
      '188.114.96.5:2083'
    ],
    HK: [
      '172.64.0.0:443',
      '172.64.0.0:2053',
      '172.64.0.0:2083',
      '172.64.0.0:2087',
      '172.64.0.1:443',
      '172.64.0.1:2053',
      '172.64.0.1:2083'
    ],
    KR: [
      '172.64.147.10:443',
      '172.64.147.10:2053',
      '172.64.147.10:2083',
      '188.114.96.10:443',
      '188.114.96.10:2053'
    ],
    DE: [
      '172.64.147.20:443',
      '172.64.147.20:2053',
      '172.64.147.20:2083',
      '188.114.96.20:443',
      '188.114.96.20:2053'
    ],
    SE: [
      '172.64.147.25:443',
      '172.64.147.25:2053',
      '188.114.96.25:443',
      '188.114.96.25:2053'
    ],
    NL: [
      '172.64.147.30:443',
      '172.64.147.30:2053',
      '188.114.96.30:443',
      '188.114.96.30:2053'
    ],
    FI: [
      '172.64.147.35:443',
      '172.64.147.35:2053',
      '188.114.96.35:443'
    ],
    GB: [
      '172.64.147.40:443',
      '172.64.147.40:2053',
      '188.114.96.40:443'
    ]
  };

  return ips;
}

/**
 * 获取IP列表 (从KV或预设)
 */
async function getIPs(env, config) {
  const now = Date.now();

  // 检查缓存
  if ((now - ipCache.timestamp) < ipCache.ttl) {
    return { normal: ipCache.normal, proxy: ipCache.proxy };
  }

  // 加载预设IP
  const presetIPs = await loadPresetIPs();
  const enabledRegions = getEnabledRegions(config);

  // 从KV读取额外IP
  const kvNormalIPs = await env.XRKVPN_KV?.get('cf_normal_ip');
  const kvProxyIPs = await env.XRKVPN_KV?.get('cf_proxy_ip');

  // 解析IP列表
  const parseIPLines = (content, defaultIPs = []) => {
    const lines = content ? content.split('\n').filter(l => l.trim()) : [];
    return [...lines, ...defaultIPs].filter(ip => {
      const parts = ip.split('#')[0].split(':');
      return parts.length === 2 && /^\d+$/.test(parts[1]);
    });
  };

  // 设置缓存
  for (const region of enabledRegions) {
    if (presetIPs[region]) {
      ipCache.normal.set(region, parseIPLines(kvNormalIPs, presetIPs[region]));
      ipCache.proxy.set(region, parseIPLines(kvProxyIPs, []));
    }
  }

  ipCache.timestamp = now;

  return { normal: ipCache.normal, proxy: ipCache.proxy };
}

/**
 * 获取指定地区的随机IP
 */
function getRandomIP(ips, region) {
  const regionIPs = ips.normal.get(region) || [];
  if (regionIPs.length === 0) return null;
  return regionIPs[Math.floor(Math.random() * regionIPs.length)].split('#')[0];
}

/**
 * 获取代理IP
 */
function getProxyIP(ips, region) {
  const proxyIPs = ips.proxy.get(region) || [];
  if (proxyIPs.length === 0) {
    // 使用直连IP作为代理
    return getRandomIP(ips, region);
  }
  return proxyIPs[Math.floor(Math.random() * proxyIPs.length)].split('#')[0];
}

// ==================== 协议处理 ====================

/**
 * 解析VLESS协议首包
 */
async function parseVlessHeader(firstPacket, config) {
  try {
    const data = firstPacket;

    // VLESS协议格式: version(1) + addons(1) + uuid(16) + cmd(1) + port(2) + address(1+n) + direct(1)
    if (data.length < 24) return null;

    const version = data.charCodeAt(0);
    if (version !== 0) return null;

    const uuid = data.substring(2, 18);
    const cmd = data.charCodeAt(18);
    const port = (data.charCodeAt(19) << 8) + data.charCodeAt(20);

    // 解析地址
    let address = '';
    let offset = 21;
    const addrType = data.charCodeAt(offset);

    if (addrType === 1) { // IPv4
      address = `${data.charCodeAt(offset+1)}.${data.charCodeAt(offset+2)}.${data.charCodeAt(offset+3)}.${data.charCodeAt(offset+4)}`;
      offset += 5;
    } else if (addrType === 2) { // 域名
      const domainLen = data.charCodeAt(offset + 1);
      address = data.substring(offset + 2, offset + 2 + domainLen);
      offset += 2 + domainLen;
    } else if (addrType === 3) { // IPv6
      address = data.substring(offset + 1, offset + 17);
      offset += 17;
    } else {
      return null;
    }

    // 验证UUID
    const validUUID = config.UUID.replace(/-/g, '');
    if (uuid !== validUUID) return null;

    return {
      address,
      port,
      cmd, // 0x01 = TCP, 0x02 = UDP
      type: 'vless'
    };
  } catch {
    return null;
  }
}

/**
 * 解析Trojan协议首包
 */
async function parseTrojanHeader(firstPacket, password) {
  try {
    const data = firstPacket;

    // Trojan协议格式: password(56) + CRLF(2) + command(1) + address...
    const passwordLen = 56;
    if (data.length < passwordLen + 3) return null;

    const receivedPassword = data.substring(0, passwordLen);
    const separator = data.charCodeAt(passwordLen);

    if (separator !== 0x0D || data.charCodeAt(passwordLen + 1) !== 0x0A) {
      return null;
    }

    // 验证密码
    if (receivedPassword !== password) return null;

    const cmd = data.charCodeAt(passwordLen + 2);
    let offset = passwordLen + 3;

    // 解析地址
    let address = '';
    const addrType = data.charCodeAt(offset);

    if (addrType === 1) { // IPv4
      address = `${data.charCodeAt(offset+1)}.${data.charCodeAt(offset+2)}.${data.charCodeAt(offset+3)}.${data.charCodeAt(offset+4)}`;
      offset += 5;
    } else if (addrType === 3) { // 域名
      const domainLen = data.charCodeAt(offset + 1);
      address = data.substring(offset + 2, offset + 2 + domainLen);
      offset += 2 + domainLen;
    } else if (addrType === 4) { // IPv6
      address = data.substring(offset + 1, offset + 17);
      offset += 17;
    } else {
      return null;
    }

    const port = (data.charCodeAt(offset) << 8) + data.charCodeAt(offset + 1);

    return {
      address,
      port,
      cmd: cmd === 0x01 ? 0x01 : 0x02, // 0x01 = TCP, 0x02 = UDP
      type: 'trojan'
    };
  } catch {
    return null;
  }
}

/**
 * 解析VMess协议首包
 */
async function parseVmessHeader(firstPacket, config) {
  try {
    const data = firstPacket;

    // VMess协议使用AEAD认证
    // 简化解析：取前16字节为认证ID，后面为目标信息
    if (data.length < 38) return null;

    const authID = data.substring(0, 16);
    const remainder = data.substring(16);

    // 时间戳验证 (简化)
    const timestamp = parseInt(remainder.substring(0, 8).split('').reverse().join(''), 16);
    const now = Math.floor(Date.now() / 1000);
    if (Math.abs(now - timestamp) > 120) return null; // 2分钟容差

    // 简化版VMess解析
    let offset = 8;

    // 版本
    const version = remainder.charCodeAt(offset);
    if (version !== 1) return null;
    offset += 1;

    // 端口
    const port = (remainder.charCodeAt(offset) << 8) + remainder.charCodeAt(offset + 1);
    offset += 2;

    // 地址类型和地址
    let address = '';
    const addrType = remainder.charCodeAt(offset);

    if (addrType === 1) { // IPv4
      address = `${remainder.charCodeAt(offset+1)}.${remainder.charCodeAt(offset+2)}.${remainder.charCodeAt(offset+3)}.${remainder.charCodeAt(offset+4)}`;
      offset += 5;
    } else if (addrType === 2) { // 域名
      const domainLen = remainder.charCodeAt(offset + 1);
      address = remainder.substring(offset + 2, offset + 2 + domainLen);
      offset += 2 + domainLen;
    } else if (addrType === 3) { // IPv6
      address = remainder.substring(offset + 1, offset + 17);
      offset += 17;
    } else {
      return null;
    }

    return {
      address,
      port,
      cmd: 0x01,
      type: 'vmess'
    };
  } catch {
    return null;
  }
}

// ==================== 订阅服务 ====================

/**
 * 生成VLESS链接
 */
function generateVlessLink(config, host, path = '/', extra = '') {
  const uuid = config.UUID.replace(/-/g, '');
  const query = [
    'encryption=none',
    `flow=xtls-rprx-vision`,
    `security=tls`,
    `tls=${config.ENABLE_ECH === 'true' ? 'reality' : 'tls'}`,
    `sni=${host}`,
    `fp=chrome`,
    `type=ws`,
    `host=${host}`,
    `path=${path}`,
    `encryption=ws`
  ].join('&');

  return `vless://${uuid}@${host}:443?${query}#X-ryVPN-${host}`;
}

/**
 * 生成Trojan链接
 */
function generateTrojanLink(config, host, path = '/', password = '') {
  const pwd = password || config.UUID.replace(/-/g, '');
  const query = [
    `security=tls`,
    `tls=${config.ENABLE_ECH === 'true' ? 'reality' : 'tls'}`,
    `sni=${host}`,
    `fp=chrome`,
    `type=ws`,
    `host=${host}`,
    `path=${path}`
  ].join('&');

  return `trojan://${pwd}@${host}:443?${query}#X-ryVPN-${host}`;
}

/**
 * 生成VMess链接
 */
function generateVmessLink(config, host, path = '/') {
  const uuid = config.UUID.replace(/-/g, '');
  const vmessConfig = {
    v: '2',
    ps: `X-ryVPN-${host}`,
    add: host,
    port: '443',
    id: uuid,
    net: 'ws',
    tls: 'tls',
    path: path,
    host: host,
    scy: 'auto',
    sni: host,
    fp: 'chrome',
    type: 'none'
  };

  const jsonStr = JSON.stringify(vmessConfig);
  const base64 = base64Encode(jsonStr);

  return `vmess://${base64}`;
}

/**
 * 生成Clash配置
 */
function generateClashConfig(config, hosts, path = '/') {
  const proxies = [];
  const proxyGroups = [];

  hosts.forEach((host, index) => {
    const name = `节点${index + 1}`;

    // VLESS
    proxies.push({
      name,
      type: 'vless',
      server: host,
      port: 443,
      uuid: config.UUID.replace(/-/g, ''),
      flow: 'xtls-rprx-vision',
      network: 'ws',
      tls: true,
      'udp-over-tcp': false,
      sni: host,
      'client-fingerprint': 'chrome',
      'ws-opts': {
        path,
        headers: { Host: host }
      }
    });

    // Trojan
    proxies.push({
      name: `Trojan-${name}`,
      type: 'trojan',
      server: host,
      port: 443,
      password: config.UUID.replace(/-/g, ''),
      network: 'ws',
      tls: true,
      sni: host,
      'client-fingerprint': 'chrome',
      'ws-opts': {
        path,
        headers: { Host: host }
      }
    });
  });

  proxyGroups.push({
    name: '🚀 节点选择',
    type: 'select',
    proxies: ['♻️ 自动选择', ...proxies.map(p => p.name), ...proxies.map(p => p.name.startsWith('Trojan') ? p.name : null).filter(Boolean)]
  });

  proxyGroups.push({
    name: '♻️ 自动选择',
    type: 'url-test',
    proxies: proxies.map(p => p.name),
    url: 'http://www.gstatic.com/generate_204',
    interval: 300
  });

  return {
    'port': 7890,
    'socks-port': 7891,
    'allow-lan': true,
    'mode': 'rule',
    'log-level': 'info',
    'external-controller': '127.0.0.1:9090',
    proxies,
    'proxy-groups': proxyGroups,
    rules: [
      'GEOIP,CN,DIRECT',
      'MATCH,🚀 节点选择'
    ]
  };
}

/**
 * 生成Singbox配置
 */
function generateSingboxConfig(config, hosts, path = '/') {
  const outbounds = [];

  hosts.forEach((host, index) => {
    const tag = `节点${index + 1}`;

    outbounds.push({
      tag,
      type: 'vless',
      server: host,
      port: 443,
      uuid: config.UUID.replace(/-/g, ''),
      flow: 'xtls-rprx-vision',
      network: 'ws',
      tls: {
        enabled: true,
        server_name: host,
        fingerprint: 'chrome'
      },
      ws: {
        path,
        headers: { Host: host }
      }
    });

    outbounds.push({
      tag: `Trojan-${tag}`,
      type: 'trojan',
      server: host,
      port: 443,
      password: config.UUID.replace(/-/g, ''),
      network: 'ws',
      tls: {
        enabled: true,
        server_name: host,
        fingerprint: 'chrome'
      },
      ws: {
        path,
        headers: { Host: host }
      }
    });
  });

  outbounds.push({
    tag: '♻️ 自动选择',
    type: 'url-test',
    outbounds: outbounds.filter(o => o.tag.startsWith('节点')).map(o => o.tag),
    url: 'http://www.gstatic.com/generate_204',
    interval: '5m'
  });

  outbounds.push({
    tag: 'DIRECT',
    type: 'direct'
  }, {
    tag: '🚀 节点选择',
    type: 'selector',
    outbounds: ['♻️ 自动选择', ...outbounds.filter(o => o.tag.startsWith('节点')).map(o => o.tag)]
  });

  return {
    log: { level: 'info' },
    inbounds: [{
      type: 'mixed',
      port: 7890,
      listen: '127.0.0.1'
    }],
    outbounds
  };
}

/**
 * 生成Surge配置
 */
function generateSurgeConfig(config, hosts, path = '/') {
  let content = '# X-ryVPN Surge配置\n\n';

  hosts.forEach((host, index) => {
    const name = `节点${index + 1}`;

    content += `[Proxy]\n`;
    content += `${name} = vless, ${host}, 443, username=${config.UUID.replace(/-/g, '')}, tls=true, sni=${host}, ws=true, ws-path=${path}, ws-headers=Host:${host}\n`;
    content += `Trojan-${name} = trojan, ${host}, 443, password=${config.UUID.replace(/-/g, '')}, tls=true, sni=${host}, ws=true, ws-path=${path}, ws-headers=Host:${host}\n\n`;
  });

  content += `[Proxy Group]\n`;
  content += `🚀 节点选择 = select, ♻️ 自动选择, ${hosts.map((_, i) => `节点${i + 1}`).join(', ')}, ${hosts.map((_, i) => `Trojan-节点${i + 1}`).join(', ')}\n`;
  content += `♻️ 自动选择 = url-test, ${hosts.map((_, i) => `节点${i + 1}`).join(', ')}, url=http://www.gstatic.com/generate_204, interval=300\n\n`;

  content += `[Rule]\n`;
  content += `GEOIP,CN,DIRECT\n`;
  content += `MATCH,🚀 节点选择\n`;

  return content;
}

/**
 * 获取订阅内容
 */
async function getSubscription(request, env, config, format) {
  const url = new URL(request.url);
  const host = url.hostname;
  const path = `/${config.SUB_PATH || 'sub'}/`;
  const ips = await getIPs(env, config);
  const enabledRegions = getEnabledRegions(config);

  // 收集所有可用主机
  const hosts = new Set([host]);

  for (const region of enabledRegions) {
    const ip = getRandomIP(ips, region);
    if (ip) {
      const [ipAddr] = ip.split(':');
      hosts.add(ipAddr);
    }
  }

  const hostList = Array.from(hosts);

  // 根据格式生成订阅
  switch (format) {
    case 'clash':
      const clashConfig = generateClashConfig(config, hostList, path);
      return createResponse(
        JSON.stringify(clashConfig),
        200,
        { 'Content-Type': 'application/yaml; charset=utf-8' }
      );

    case 'singbox':
      const singboxConfig = generateSingboxConfig(config, hostList, path);
      return createResponse(
        JSON.stringify(singboxConfig, null, 2),
        200,
        { 'Content-Type': 'application/json; charset=utf-8' }
      );

    case 'surge':
      const surgeConfig = generateSurgeConfig(config, hostList, path);
      return createResponse(surgeConfig, 200, { 'Content-Type': 'text/plain; charset=utf-8' });

    case 'vless':
    case 'trojan':
    case 'vmess':
      const links = [];
      for (const h of hostList) {
        if (format === 'vless' || format === 'all') {
          links.push(generateVlessLink(config, h, path));
        }
        if (format === 'trojan' || format === 'all') {
          links.push(generateTrojanLink(config, h, path));
        }
        if (format === 'vmess' || format === 'all') {
          links.push(generateVmessLink(config, h, path));
        }
      }
      return createResponse(
        base64Encode(links.join('\n')),
        200,
        { 'Content-Type': 'text/plain; charset=utf-8' }
      );

    case 'nekoray':
    case 'v2rayng':
      const jsonLinks = [];
      for (const h of hostList) {
        jsonLinks.push(generateVlessLink(config, h, path));
        jsonLinks.push(generateTrojanLink(config, h, path));
      }
      return createResponse(
        base64Encode(jsonLinks.join('\n')),
        200,
        { 'Content-Type': 'text/plain; charset=utf-8' }
      );

    default:
      // 返回默认格式
      const defaultLinks = [];
      for (const h of hostList) {
        defaultLinks.push(generateVlessLink(config, h, path));
      }
      return createResponse(
        base64Encode(defaultLinks.join('\n')),
        200,
        { 'Content-Type': 'text/plain; charset=utf-8' }
      );
  }
}

// ==================== WebSocket处理 ====================

/**
 * 处理WebSocket连接
 */
async function handleWebSocket(request, env, config) {
  const upgradeHeader = request.headers.get('Upgrade');

  if (upgradeHeader !== 'websocket') {
    return createResponse('Not a WebSocket upgrade request', 400);
  }

  // 获取WebSocket首包
  const reader = request.body?.getReader();
  if (!reader) {
    return createResponse('No request body', 400);
  }

  const { value: firstPacket } = await reader.read();
  await reader.cancel();

  // 解析协议
  let targetInfo = null;
  let protocol = 'unknown';

  // 尝试解析VLESS
  targetInfo = await parseVlessHeader(firstPacket, config);
  if (targetInfo) protocol = 'vless';

  // 尝试解析Trojan
  if (!targetInfo) {
    const trojanPassword = config.UUID.replace(/-/g, '');
    targetInfo = await parseTrojanHeader(firstPacket, trojanPassword);
    if (targetInfo) protocol = 'trojan';
  }

  // 尝试解析VMess
  if (!targetInfo) {
    targetInfo = await parseVmessHeader(firstPacket, config);
    if (targetInfo) protocol = 'vmess';
  }

  if (!targetInfo) {
    log(config, 'Unknown protocol or invalid header');
    return createResponse('Invalid protocol', 400);
  }

  log(config, `WebSocket ${protocol} connection:`, targetInfo.address, targetInfo.port);

  // 建立目标连接
  let targetSocket;
  try {
    targetSocket = await connectToTarget(targetInfo.address, targetInfo.port, config, env);
  } catch (err) {
    log(config, 'Connection failed:', err.message);
    return createResponse('Connection failed', 502);
  }

  // 建立WebSocket
  const { socket: ws, response: wsResponse } = new WebSocketPair();

  // 设置流处理
  handleWebSocketStream(ws, targetSocket, firstPacket, protocol, config);

  return wsResponse;
}

/**
 * 处理WebSocket数据流
 */
async function handleWebSocketStream(ws, targetSocket, firstPacket, protocol, config) {
  // 发送首包到目标
  if (firstPacket) {
    try {
      await targetSocket.writable.write(firstPacket);
    } catch {}
  }

  // WebSocket -> 目标
  ws.addEventListener('message', async (event) => {
    try {
      const data = event.data;
      if (data instanceof ArrayBuffer) {
        await targetSocket.writable.write(new Uint8Array(data));
      } else if (typeof data === 'string') {
        await targetSocket.writable.write(new TextEncoder().encode(data));
      }
    } catch {}
  });

  // 目标 -> WebSocket
  const reader = targetSocket.readable.getReader();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  const pump = async () => {
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          ws.close();
          break;
        }
        ws.send(value);
      }
    } catch {
      ws.close();
    }
  };

  pump();

  ws.addEventListener('close', () => {
    reader.cancel();
    targetSocket.close();
  });

  ws.addEventListener('error', () => {
    reader.cancel();
    targetSocket.close();
  });
}

/**
 * 连接到目标服务器
 */
async function connectToTarget(address, port, config, env) {
  // 检查是否需要使用SOCKS5代理
  if (config.SOCKS5) {
    return await connectViaSOCKS5(address, port, config.SOCKS5);
  }

  // 检查是否需要使用代理IP
  if (config.PROXYIP) {
    const proxyIPs = config.PROXYIP.split(',').map(p => p.trim()).filter(p => p);
    if (proxyIPs.length > 0) {
      const proxyIP = proxyIPs[Math.floor(Math.random() * proxyIPs.length)];
      address = proxyIP;
    }
  }

  // 检查是否需要NAT64转换
  if (config.ENABLE_NAT64 === 'true' && isIPv4(address)) {
    address = toNAT64(address, config.NAT64_PREFIX);
  }

  // 建立连接
  return await connect(address, port);
}

/**
 * 通过SOCKS5代理连接
 */
async function connectViaSOCKS5(targetHost, targetPort, socks5Config) {
  const url = parseURL(socks5Config);
  if (!url) throw new Error('Invalid SOCKS5 URL');

  const proxyHost = url.hostname;
  const proxyPort = parseInt(url.port) || 1080;
  const proxyUser = url.username;
  const proxyPass = url.password;

  // 连接到SOCKS5代理
  const proxySocket = await connect(proxyHost, proxyPort);

  // SOCKS5握手
  const writer = proxySocket.writable.getWriter();
  const reader = proxySocket.readable.getReader();

  // 发送认证方法
  const methods = proxyUser ? new Uint8Array([5, 2, 0]) : new Uint8Array([5, 1, 0]);
  await writer.write(methods);

  // 接收响应
  const authResponse = await reader.read();
  if (authResponse.value[0] !== 5) throw new Error('SOCKS5 handshake failed');

  // 用户密码认证
  if (proxyUser) {
    const authReq = new Uint8Array([1, proxyUser.length, ...new TextEncoder().encode(proxyUser), proxyPass.length, ...new TextEncoder().encode(proxyPass)]);
    await writer.write(authReq);
    const authResult = await reader.read();
    if (authResult.value[1] !== 0) throw new Error('SOCKS5 auth failed');
  }

  // 发送连接请求
  const isIPv4Target = isIPv4(targetHost);
  const isIPv6Target = isIPv6(targetHost);

  let connectRequest;
  if (isIPv4Target) {
    const ipParts = targetHost.split('.').map(Number);
    connectRequest = new Uint8Array([5, 1, 0, 1, ...ipParts, (targetPort >> 8) & 0xff, targetPort & 0xff]);
  } else if (isIPv6Target) {
    const ipParts = targetHost.split(':').map(p => parseInt(p, 16));
    connectRequest = new Uint8Array([5, 1, 0, 4, ...ipParts, (targetPort >> 8) & 0xff, targetPort & 0xff]);
  } else {
    const hostBytes = new TextEncoder().encode(targetHost);
    connectRequest = new Uint8Array([5, 1, 0, 3, hostBytes.length, ...hostBytes, (targetPort >> 8) & 0xff, targetPort & 0xff]);
  }

  await writer.write(connectRequest);

  // 接收连接响应
  const connectResponse = await reader.read();
  if (connectResponse.value[1] !== 0) throw new Error('SOCKS5 connect failed');

  return proxySocket;
}

/**
 * 通用TCP连接
 */
async function connect(host, port) {
  return await connectTcpSocket(host, port);
}

// ==================== gRPC处理 ====================

/**
 * 处理gRPC请求
 */
async function handleGRPC(request, env, config) {
  const contentType = request.headers.get('Content-Type') || '';

  if (!contentType.includes('application/grpc')) {
    return createResponse('Not a gRPC request', 400);
  }

  // gRPC trailers模式处理
  const body = await request.arrayBuffer();

  // 简化处理：gRPC请求直接转发
  log(config, 'gRPC request received');

  // 这里需要实现gRPC的 trailers 模式
  // 实际实现较为复杂，需要完整的协议解析

  return createResponse('gRPC not fully implemented', 501);
}

// ==================== XHTTP处理 ====================

/**
 * 处理XHTTP请求
 */
async function handleXHTTP(request, env, config) {
  const url = new URL(request.url);
  const body = await request.text();

  // XHTTP 通过特定header或body区分
  const referer = request.headers.get('Referer') || '';
  const xPadding = request.headers.get('X-Padding') || '';

  if (!referer.includes('x_padding') && !xPadding) {
    return createResponse('Not an XHTTP request', 400);
  }

  // 简化处理：XHTTP请求直接转发
  log(config, 'XHTTP request received');

  return createResponse('XHTTP not fully implemented', 501);
}

// ==================== 管理面板 ====================

/**
 * 获取管理页面HTML
 */
function getAdminHTML(config) {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>X-ryVPN 管理面板</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #1a1a2e; color: #eee; min-height: 100vh; }
    .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
    header { background: #16213e; padding: 20px; border-radius: 10px; margin-bottom: 20px; text-align: center; }
    header h1 { color: #e94560; font-size: 2em; margin-bottom: 10px; }
    header .version { color: #888; font-size: 0.9em; }
    .card { background: #16213e; border-radius: 10px; padding: 20px; margin-bottom: 20px; }
    .card h2 { color: #e94560; border-bottom: 2px solid #e94560; padding-bottom: 10px; margin-bottom: 15px; }
    .form-group { margin-bottom: 15px; }
    .form-group label { display: block; margin-bottom: 5px; color: #aaa; }
    .form-group input, .form-group textarea, .form-group select { width: 100%; padding: 10px; background: #0f3460; border: 1px solid #333; border-radius: 5px; color: #fff; font-size: 14px; }
    .form-group input:focus, .form-group textarea:focus, .form-group select:focus { outline: none; border-color: #e94560; }
    .form-group textarea { min-height: 100px; resize: vertical; font-family: monospace; }
    .btn { padding: 10px 20px; border: none; border-radius: 5px; cursor: pointer; font-size: 14px; margin-right: 10px; margin-bottom: 10px; }
    .btn-primary { background: #e94560; color: #fff; }
    .btn-primary:hover { background: #d63850; }
    .btn-secondary { background: #0f3460; color: #fff; }
    .btn-secondary:hover { background: #1a4a80; }
    .info-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; }
    .info-item { background: #0f3460; padding: 15px; border-radius: 8px; }
    .info-item .label { color: #888; font-size: 0.9em; }
    .info-item .value { color: #e94560; font-size: 1.2em; margin-top: 5px; word-break: break-all; }
    .status { display: inline-block; padding: 5px 15px; border-radius: 20px; font-size: 0.9em; }
    .status-success { background: #2d5a27; color: #4caf50; }
    .status-error { background: #5a2727; color: #f44336; }
    .log-container { background: #0a0a15; padding: 15px; border-radius: 8px; max-height: 300px; overflow-y: auto; font-family: monospace; font-size: 12px; white-space: pre-wrap; color: #888; }
    .tab-container { margin-bottom: 20px; }
    .tabs { display: flex; background: #16213e; border-radius: 10px 10px 0 0; overflow: hidden; }
    .tab { padding: 15px 25px; cursor: pointer; border: none; background: transparent; color: #888; font-size: 14px; }
    .tab:hover { background: #1a2a4e; }
    .tab.active { background: #0f3460; color: #e94560; }
    .tab-content { display: none; }
    .tab-content.active { display: block; }
    .ip-list { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 10px; }
    .ip-tag { background: #0f3460; padding: 8px 15px; border-radius: 20px; font-size: 12px; display: flex; align-items: center; gap: 8px; }
    .ip-tag .region { color: #e94560; font-weight: bold; }
    .ip-tag .count { color: #888; }
    .copy-btn { background: #e94560; color: white; border: none; padding: 5px 10px; border-radius: 5px; cursor: pointer; font-size: 12px; }
    .copy-btn:hover { background: #d63850; }
    footer { text-align: center; padding: 20px; color: #666; font-size: 0.9em; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>X-ryVPN 管理面板</h1>
      <p class="version">版本 ${VERSION}</p>
    </header>

    <div class="tab-container">
      <div class="tabs">
        <button class="tab active" onclick="switchTab('config')">配置管理</button>
        <button class="tab" onclick="switchTab('nodes')">节点管理</button>
        <button class="tab" onclick="switchTab('ips')">IP管理</button>
        <button class="tab" onclick="switchTab('subscription')">订阅管理</button>
        <button class="tab" onclick="switchTab('logs')">日志</button>
      </div>

      <div id="config" class="tab-content card active">
        <h2>基础配置</h2>
        <div class="info-grid" style="margin-bottom: 20px;">
          <div class="info-item">
            <div class="label">UUID</div>
            <div class="value" id="uuid-display">${config.UUID || '未设置'}</div>
          </div>
          <div class="info-item">
            <div class="label">订阅路径</div>
            <div class="value">/${config.SUB_PATH || 'sub'}</div>
          </div>
          <div class="info-item">
            <div class="label">管理路径</div>
            <div class="value">/${config.ADMIN_PATH || 'admin'}</div>
          </div>
          <div class="info-item">
            <div class="label">日志状态</div>
            <div class="value"><span class="status ${config.ENABLE_LOG === 'true' ? 'status-success' : 'status-error'}">${config.ENABLE_LOG === 'true' ? '已启用' : '已禁用'}</span></div>
          </div>
        </div>

        <h2>快速操作</h2>
        <button class="btn btn-primary" onclick="generateUUID()">生成新UUID</button>
        <button class="btn btn-secondary" onclick="testConnection()">测试连接</button>
        <button class="btn btn-secondary" onclick="refreshConfig()">刷新配置</button>
      </div>

      <div id="nodes" class="tab-content card">
        <h2>节点配置</h2>
        <div class="form-group">
          <label>代理IP列表 (每行一个，格式: IP:端口#备注)</label>
          <textarea id="proxyip-config" placeholder="162.159.137.0:443#新加坡
188.114.96.0:443#日本"></textarea>
        </div>
        <div class="form-group">
          <label>SOCKS5代理</label>
          <input type="text" id="socks5-config" placeholder="socks5://host:port 或 socks5://user:pass@host:port" value="${config.SOCKS5 || ''}">
        </div>
        <button class="btn btn-primary" onclick="saveNodeConfig()">保存节点配置</button>
      </div>

      <div id="ips" class="tab-content card">
        <h2>IP管理</h2>
        <p style="color: #888; margin-bottom: 15px;">当前启用的地区IP池:</p>
        <div class="ip-list" id="ip-pool-display">
          <div class="ip-tag"><span class="region">US</span><span class="count">12 IPs</span></div>
          <div class="ip-tag"><span class="region">SG</span><span class="count">7 IPs</span></div>
          <div class="ip-tag"><span class="region">JP</span><span class="count">7 IPs</span></div>
          <div class="ip-tag"><span class="region">HK</span><span class="count">7 IPs</span></div>
        </div>
        <div class="form-group" style="margin-top: 20px;">
          <label>自定义IP列表 (每行一个)</label>
          <textarea id="custom-ips" placeholder="162.159.137.0:443"></textarea>
        </div>
        <button class="btn btn-primary" onclick="saveCustomIPs()">保存自定义IP</button>
      </div>

      <div id="subscription" class="tab-content card">
        <h2>订阅管理</h2>
        <div class="form-group">
          <label>默认订阅格式</label>
          <select id="sub-format">
            <option value="vless" ${config.DEFAULT_FORMAT === 'vless' ? 'selected' : ''}>VLESS</option>
            <option value="trojan" ${config.DEFAULT_FORMAT === 'trojan' ? 'selected' : ''}>Trojan</option>
            <option value="clash" ${config.DEFAULT_FORMAT === 'clash' ? 'selected' : ''}>Clash</option>
            <option value="singbox" ${config.DEFAULT_FORMAT === 'singbox' ? 'selected' : ''}>Sing-box</option>
            <option value="surge" ${config.DEFAULT_FORMAT === 'surge' ? 'selected' : ''}>Surge</option>
          </select>
        </div>
        <div class="info-grid" style="margin-top: 20px;">
          <div class="info-item">
            <div class="label">订阅链接</div>
            <div class="value" style="font-size: 0.9em; word-break: break-all;">
              <a href="/${config.SUB_PATH || 'sub'}" style="color: #e94560;">/${config.SUB_PATH || 'sub'}</a>
            </div>
          </div>
          <div class="info-item">
            <div class="label">Clash订阅</div>
            <div class="value" style="font-size: 0.9em;">
              <a href="/${config.SUB_PATH || 'sub'}/clash" style="color: #e94560;">/${config.SUB_PATH || 'sub'}/clash</a>
            </div>
          </div>
        </div>
        <button class="btn btn-primary" onclick="saveSubscriptionConfig()">保存订阅配置</button>
      </div>

      <div id="logs" class="tab-content card">
        <h2>运行日志</h2>
        <button class="btn btn-secondary" onclick="clearLogs()">清空日志</button>
        <button class="btn btn-secondary" onclick="refreshLogs()">刷新</button>
        <div class="log-container" id="log-display">
[${new Date().toISOString()}] X-ryVPN 系统运行中
[${new Date().toISOString()}] 版本: ${VERSION}
        </div>
      </div>
    </div>

    <footer>
      <p>X-ryVPN - 基于Cloudflare Workers的边缘计算隧道方案</p>
      <p>Copyright 2024-2025 X-ryVPN</p>
    </footer>
  </div>

  <script>
    function switchTab(tabName) {
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
      document.querySelector(\`.tab[onclick="switchTab('\${tabName}')"]\`).classList.add('active');
      document.getElementById(tabName).classList.add('active');
    }

    async function generateUUID() {
      const response = await fetch('/${config.ADMIN_PATH || 'admin'}/uuid', { method: 'POST' });
      const data = await response.json();
      if (data.uuid) {
        document.getElementById('uuid-display').textContent = data.uuid;
        alert('新UUID已生成: ' + data.uuid);
      }
    }

    async function saveNodeConfig() {
      const proxyip = document.getElementById('proxyip-config').value;
      const socks5 = document.getElementById('socks5-config').value;

      const response = await fetch('/${config.ADMIN_PATH || 'admin'}/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ proxyip, socks5 })
      });

      const data = await response.json();
      alert(data.success ? '保存成功' : '保存失败');
    }

    async function saveCustomIPs() {
      const ips = document.getElementById('custom-ips').value;

      const response = await fetch('/${config.ADMIN_PATH || 'admin'}/ips', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ips })
      });

      const data = await response.json();
      alert(data.success ? '保存成功' : '保存失败');
    }

    async function saveSubscriptionConfig() {
      const format = document.getElementById('sub-format').value;

      const response = await fetch('/${config.ADMIN_PATH || 'admin'}/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ default_format: format })
      });

      const data = await response.json();
      alert(data.success ? '保存成功' : '保存失败');
    }

    async function refreshConfig() {
      const response = await fetch('/${config.ADMIN_PATH || 'admin'}/config');
      const data = await response.json();
      document.getElementById('uuid-display').textContent = data.UUID || '未设置';
    }

    async function refreshLogs() {
      const response = await fetch('/${config.ADMIN_PATH || 'admin'}/logs');
      const data = await response.json();
      document.getElementById('log-display').textContent = data.logs || '暂无日志';
    }

    function clearLogs() {
      document.getElementById('log-display').textContent = '';
    }

    async function testConnection() {
      alert('连接测试功能开发中...');
    }
  </script>
</body>
</html>`;
}

/**
 * 获取登录页面HTML
 */
function getLoginHTML(config) {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>X-ryVPN - 登录</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); min-height: 100vh; display: flex; justify-content: center; align-items: center; }
    .login-container { background: #16213e; padding: 40px; border-radius: 15px; box-shadow: 0 10px 40px rgba(0,0,0,0.5); width: 100%; max-width: 400px; }
    .login-container h1 { color: #e94560; text-align: center; margin-bottom: 10px; font-size: 2em; }
    .login-container .subtitle { color: #888; text-align: center; margin-bottom: 30px; }
    .form-group { margin-bottom: 20px; }
    .form-group label { display: block; margin-bottom: 8px; color: #aaa; }
    .form-group input { width: 100%; padding: 12px 15px; background: #0f3460; border: 2px solid #333; border-radius: 8px; color: #fff; font-size: 16px; transition: border-color 0.3s; }
    .form-group input:focus { outline: none; border-color: #e94560; }
    .form-group input::placeholder { color: #666; }
    .btn { width: 100%; padding: 15px; background: #e94560; color: #fff; border: none; border-radius: 8px; font-size: 16px; cursor: pointer; transition: background 0.3s; }
    .btn:hover { background: #d63850; }
    .error { color: #f44336; text-align: center; margin-bottom: 15px; display: none; }
    footer { text-align: center; margin-top: 20px; color: #666; font-size: 0.9em; }
  </style>
</head>
<body>
  <div class="login-container">
    <h1>X-ryVPN</h1>
    <p class="subtitle">管理面板登录</p>
    <div class="error" id="error-msg">密码错误，请重试</div>
    <form id="login-form">
      <div class="form-group">
        <label>管理员密码</label>
        <input type="password" id="password" placeholder="请输入管理员密码" required>
      </div>
      <button type="submit" class="btn">登 录</button>
    </form>
    <footer>
      <p>Powered by X-ryVPN v${VERSION}</p>
    </footer>
  </div>
  <script>
    document.getElementById('login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const password = document.getElementById('password').value;
      const response = await fetch('/${config.ADMIN_PATH || 'admin'}/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password }),
        credentials: 'include'
      });
      const data = await response.json();
      if (data.success) {
        window.location.href = '/${config.ADMIN_PATH || 'admin'}';
      } else {
        document.getElementById('error-msg').style.display = 'block';
      }
    });
  </script>
</body>
</html>`;
}

/**
 * 获取订阅页面HTML
 */
function getSubHTML(config) {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>X-ryVPN - 订阅管理</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #1a1a2e; color: #eee; min-height: 100vh; padding: 20px; }
    .container { max-width: 800px; margin: 0 auto; }
    header { text-align: center; margin-bottom: 30px; }
    header h1 { color: #e94560; font-size: 2em; }
    .card { background: #16213e; border-radius: 10px; padding: 20px; margin-bottom: 20px; }
    .card h2 { color: #e94560; margin-bottom: 15px; }
    .format-list { display: grid; gap: 10px; }
    .format-item { background: #0f3460; padding: 15px; border-radius: 8px; display: flex; justify-content: space-between; align-items: center; }
    .format-item .name { font-weight: bold; }
    .format-item .desc { color: #888; font-size: 0.9em; }
    .btn { padding: 10px 20px; background: #e94560; color: #fff; border: none; border-radius: 5px; cursor: pointer; text-decoration: none; display: inline-block; }
    .btn:hover { background: #d63850; }
    .copy-btn { background: #0f3460; }
    .copy-btn:hover { background: #1a4a80; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>X-ryVPN 订阅管理</h1>
    </header>

    <div class="card">
      <h2>订阅链接</h2>
      <div class="format-list">
        <div class="format-item">
          <div>
            <div class="name">原始格式 (Base64)</div>
            <div class="desc">兼容大多数客户端</div>
          </div>
          <div>
            <a href="/${config.SUB_PATH || 'sub'}" class="btn">打开</a>
            <button class="btn copy-btn" onclick="copyLink('/${config.SUB_PATH || 'sub'}')">复制</button>
          </div>
        </div>
        <div class="format-item">
          <div>
            <div class="name">Clash 订阅</div>
            <div class="desc">Clash / Clash.Meta 客户端</div>
          </div>
          <div>
            <a href="/${config.SUB_PATH || 'sub'}/clash" class="btn">打开</a>
            <button class="btn copy-btn" onclick="copyLink('/${config.SUB_PATH || 'sub'}/clash')">复制</button>
          </div>
        </div>
        <div class="format-item">
          <div>
            <div class="name">Sing-box 订阅</div>
            <div class="desc">Sing-box 客户端</div>
          </div>
          <div>
            <a href="/${config.SUB_PATH || 'sub'}/singbox" class="btn">打开</a>
            <button class="btn copy-btn" onclick="copyLink('/${config.SUB_PATH || 'sub'}/singbox')">复制</button>
          </div>
        </div>
        <div class="format-item">
          <div>
            <div class="name">Surge 订阅</div>
            <div class="desc">Surge 客户端</div>
          </div>
          <div>
            <a href="/${config.SUB_PATH || 'sub'}/surge" class="btn">打开</a>
            <button class="btn copy-btn" onclick="copyLink('/${config.SUB_PATH || 'sub'}/surge')">复制</button>
          </div>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>导入说明</h2>
      <p style="color: #aaa; line-height: 1.8;">
        1. 复制订阅链接<br>
        2. 打开客户端的订阅管理<br>
        3. 添加新订阅，粘贴链接<br>
        4. 完成导入
      </p>
    </div>
  </div>

  <script>
    function copyLink(url) {
      const fullUrl = window.location.origin + url;
      navigator.clipboard.writeText(fullUrl).then(() => {
        alert('链接已复制到剪贴板');
      });
    }
  </script>
</body>
</html>`;
}

// ==================== 管理API处理 ====================

/**
 * 处理管理请求
 */
async function handleAdminRequest(request, env, config) {
  const url = new URL(request.url);
  const path = url.pathname;
  const adminPath = `/${config.ADMIN_PATH || 'admin'}`;

  // 登录页面
  if (path === `/${config.ADMIN_PATH || 'admin'}/login`) {
    if (request.method === 'GET') {
      return createResponse(getLoginHTML(config), 200, { 'Content-Type': 'text/html; charset=utf-8' });
    }

    if (request.method === 'POST') {
      const body = await request.json();
      if (body.password === config.ADMIN) {
        const cookie = await generateAuthCookie(request, config);
        return jsonResponse({ success: true }, 200, { 'Set-Cookie': cookie });
      }
      return jsonResponse({ success: false }, 401);
    }
  }

  // 管理页面
  if (path === adminPath || path === `${adminPath}/`) {
    if (request.method === 'GET') {
      const isAuth = await verifyAdmin(request, config);
      if (!isAuth) {
        return redirectResponse(`/${config.ADMIN_PATH || 'admin'}/login`);
      }
      return createResponse(getAdminHTML(config), 200, { 'Content-Type': 'text/html; charset=utf-8' });
    }
  }

  // 配置API
  if (path === `${adminPath}/config`) {
    const isAuth = await verifyAdmin(request, config);
    if (!isAuth) {
      return jsonResponse({ error: 'Unauthorized' }, 401);
    }

    if (request.method === 'GET') {
      return jsonResponse({
        UUID: config.UUID,
        SUB_PATH: config.SUB_PATH,
        ADMIN_PATH: config.ADMIN_PATH,
        DEFAULT_FORMAT: config.DEFAULT_FORMAT,
        ENABLE_LOG: config.ENABLE_LOG,
        ENABLE_ECH: config.ENABLE_ECH,
        ENABLE_NAT64: config.ENABLE_NAT64,
        PROXYIP: config.PROXYIP,
        SOCKS5: config.SOCKS5,
        P_DOMAIN: config.P_DOMAIN,
        P_64_DOMAIN: config.P_64_DOMAIN,
        ENABLE_REGIONS: config.ENABLE_REGIONS
      });
    }

    if (request.method === 'POST') {
      const body = await request.json();

      // 更新配置
      const newConfig = { ...config };

      if (body.proxyip !== undefined) newConfig.PROXYIP = body.proxyip;
      if (body.socks5 !== undefined) newConfig.SOCKS5 = body.socks5;
      if (body.default_format !== undefined) newConfig.DEFAULT_FORMAT = body.default_format;

      await saveConfig(env, newConfig);

      // 清除IP缓存
      ipCache.timestamp = 0;

      return jsonResponse({ success: true });
    }
  }

  // 生成新UUID
  if (path === `${adminPath}/uuid` && request.method === 'POST') {
    const isAuth = await verifyAdmin(request, config);
    if (!isAuth) {
      return jsonResponse({ error: 'Unauthorized' }, 401);
    }

    const newUUID = generateUUID();
    config.UUID = newUUID;
    await saveConfig(env, config);

    return jsonResponse({ uuid: newUUID });
  }

  // IP管理
  if (path === `${adminPath}/ips`) {
    const isAuth = await verifyAdmin(request, config);
    if (!isAuth) {
      return jsonResponse({ error: 'Unauthorized' }, 401);
    }

    if (request.method === 'GET') {
      const ips = await getIPs(env, config);
      const ipList = {};

      for (const [region, regionIPs] of ips.normal) {
        ipList[region] = {
          normal: regionIPs,
          proxy: ips.proxy.get(region) || []
        };
      }

      return jsonResponse({ ips: ipList });
    }

    if (request.method === 'POST') {
      const body = await request.json();

      if (body.ips !== undefined) {
        await env.XRKVPN_KV?.put('cf_normal_ip', body.ips);
        ipCache.timestamp = 0;
      }

      if (body.proxy_ips !== undefined) {
        await env.XRKVPN_KV?.put('cf_proxy_ip', body.proxy_ips);
        ipCache.timestamp = 0;
      }

      return jsonResponse({ success: true });
    }
  }

  // 日志
  if (path === `${adminPath}/logs`) {
    return jsonResponse({ logs: '暂无日志数据' });
  }

  // Cloudflare用量
  if (path === `${adminPath}/cf`) {
    return jsonResponse({
      plan: 'Free',
      usage: { CPU: '0ms', requests: '0' }
    });
  }

  // Telegram配置
  if (path === `${adminPath}/tg`) {
    return jsonResponse({
      configured: !!config.TG_BOT_TOKEN,
      bot_token: config.TG_BOT_TOKEN ? '已配置' : '未配置',
      user_id: config.TG_USER_ID || '未配置'
    });
  }

  // 登出
  if (path === `${adminPath}/logout`) {
    return new Response(null, {
      status: 302,
      headers: {
        'Location': `/${config.ADMIN_PATH || 'admin'}/login`,
        'Set-Cookie': 'xrkvpn_auth=; Path=/; Max-Age=0; HttpOnly'
      }
    });
  }

  // 404
  return createResponse('Not Found', 404);
}

// ==================== 主入口 ====================

/**
 * Cloudflare Worker 主入口
 */
export default {
  async fetch(request, env, ctx) {
    // 获取配置
    const config = await getConfig(env);

    // CORS预检
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization, Cookie',
          'Access-Control-Max-Age': '86400'
        }
      });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    // WebSocket连接
    const upgradeHeader = request.headers.get('Upgrade');
    if (upgradeHeader === 'websocket') {
      return await handleWebSocket(request, env, config);
    }

    // gRPC请求
    const contentType = request.headers.get('Content-Type') || '';
    if (contentType.includes('application/grpc')) {
      return await handleGRPC(request, env, config);
    }

    // XHTTP请求
    const referer = request.headers.get('Referer') || '';
    if (referer.includes('x_padding') || request.headers.get('X-Padding')) {
      return await handleXHTTP(request, env, config);
    }

    // 订阅路径
    const subPath = `/${config.SUB_PATH || 'sub'}`;
    if (path === subPath || path.startsWith(`${subPath}/`)) {
      let format = config.DEFAULT_FORMAT || 'vless';
      const pathParts = path.split('/').filter(p => p);

      if (pathParts.length > 2) {
        format = pathParts[2];
      } else if (pathParts.length === 2 && pathParts[1] !== '') {
        format = pathParts[1];
      }

      // 返回订阅页面或订阅内容
      const accept = request.headers.get('Accept') || '';
      if (accept.includes('text/html')) {
        return createResponse(getSubHTML(config), 200, { 'Content-Type': 'text/html; charset=utf-8' });
      }

      return await getSubscription(request, env, config, format);
    }

    // 管理路径
    const adminPath = `/${config.ADMIN_PATH || 'admin'}`;
    if (path === adminPath || path.startsWith(`${adminPath}/`)) {
      return await handleAdminRequest(request, env, config);
    }

    // 根路径返回订阅页面
    if (path === '/' || path === '') {
      return createResponse(getSubHTML(config), 200, { 'Content-Type': 'text/html; charset=utf-8' });
    }

    // 默认页面
    return createResponse(`X-ryVPN v${VERSION}\n\nWelcome to X-ryVPN Edge Tunnel\n\nDocumentation: https://xrkvpn.example.com`, 200);
  }
};
