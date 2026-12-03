import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const enabled = value => /^(?:1|true|yes|on)$/i.test(value || '');
export const maxNodeLength = 8192;

function publicAddress(address) {
  switch (isIP(address)) {
    case 4: {
      const [a, b, c] = address.split('.').map(Number);
      return a > 0 && a < 224 && a !== 10 && a !== 127 &&
        !(a === 100 && b >= 64 && b <= 127) && !(a === 169 && b === 254) &&
        !(a === 172 && b >= 16 && b <= 31) &&
        !(a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99))) &&
        !(a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) &&
        !(a === 203 && b === 0 && c === 113);
    }
    case 6: {
      const normalized = new URL(`https://[${address}]/`).hostname.slice(1, -1);
      const [first, second] = normalized.split(':');
      return /^[23][a-f0-9]{3}:/.test(normalized) && !['2002', '3fff'].includes(first) &&
        !(first === '2001' && (parseInt(second || '0', 16) < 0x200 || second === 'db8'));
    }
    default: return false;
  }
}

function canonicalHost(input) {
  const host = input.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (isIP(host)) {
    if (publicAddress(host)) return host;
  } else if (/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*$/.test(host) &&
      !/\.(?:localhost|localdomain|local|internal|lan|home|onion)$/.test(host)) {
    return host;
  }
  throw new Error('非公网主机');
}

export function publicURL(input) {
  const url = new URL(input);
  if (url.protocol !== 'https:' || url.username || url.password) throw new Error('只接受无 URL 凭据的 HTTPS 地址');
  canonicalHost(url.hostname);
  url.hash = '';
  return url;
}

export async function resolvePublicHost(input, resolve = lookup) {
  const host = canonicalHost(input);
  const family = isIP(host);
  if (family) return { address: host, family };
  const addresses = await resolve(host, { all: true });
  if (addresses.length === 0 || addresses.some(item => !publicAddress(item.address))) {
    throw new Error('DNS 返回了非公网地址或无地址');
  }
  return addresses.find(item => item.family === 4) || addresses[0];
}

export function parseNode(raw) {
  if (!raw || raw.length > maxNodeLength) return null;
  const hashIndex = raw.indexOf('#');
  const body = hashIndex === -1 ? raw : raw.slice(0, hashIndex);
  if (/[\s\u0000-\u001f\u007f]/.test(body)) return null;
  const normalized = hashIndex === -1 ? body :
    `${body}#${raw.slice(hashIndex + 1).trim().replace(/[\s\u0000-\u001f\u007f]+/g, '%20')}`;
  if (normalized.length > maxNodeLength) return null;
  try {
    const uri = new URL(body);
    const scheme = uri.protocol === 'hy2:' ? 'hysteria2' : uri.protocol.slice(0, -1);
    if (!['vless', 'hysteria2'].includes(scheme) || uri.port === '0') return null;
    const userInfo = /^[a-z0-9+.-]+:\/\/([^@/?#]+)@/i.exec(body)?.[1];
    if (!userInfo) return null;
    const credential = decodeURIComponent(userInfo);
    if (/[\u0000-\u001f\u007f]/.test(credential)) return null;
    const host = canonicalHost(new URL(`https://${uri.hostname}/`).hostname);
    const port = Number(uri.port || 443);
    const query = uri.searchParams;
    const outbound = { type: scheme, tag: 'candidate', server: host, server_port: port };
    const security = (query.get('security') || '').toLowerCase();
    const alpn = (query.get('alpn') || '').split(/[,\s|]+/).filter(Boolean);
    if (scheme === 'hysteria2' || security === 'tls' || security === 'reality') {
      outbound.tls = {
        enabled: true, server_name: query.get('sni') || query.get('peer') ||
          (scheme === 'vless' && (query.get('host') || query.get('authority'))) || host
      };
      if (alpn.length > 0) outbound.tls.alpn = alpn;
      if (enabled(query.get('insecure') || query.get('allowInsecure') || query.get('allowinsecure') ||
          query.get('skip-cert-verify'))) outbound.tls.insecure = true;
    }

    if (scheme === 'hysteria2') {
      if (!credential || query.has('pinSHA256') || query.has('mport') || query.has('ports')) return null;
      const obfs = query.get('obfs') || '';
      const password = query.get('obfs-password') || '';
      if (obfs && (obfs !== 'salamander' || !password)) return null;
      outbound.password = credential;
      if (obfs) outbound.obfs = { type: obfs, password };
    } else {
      if (!uuid.test(credential) || !['', 'none', 'tls', 'reality'].includes(security) ||
          !['', 'none'].includes(query.get('encryption') || '') || query.has('ech')) return null;
      outbound.uuid = credential;
      const flow = query.get('flow') || '';
      if (flow) outbound.flow = flow;
      if (security === 'reality') {
        const publicKey = query.get('pbk') || '';
        const shortID = query.get('sid') || '';
        if (!/^[a-z0-9_-]{43}=?$/i.test(publicKey) || !/^(?:[0-9a-f]{2}){0,8}$/i.test(shortID)) return null;
        outbound.tls.reality = { enabled: true, public_key: publicKey, short_id: shortID };
      }
      const fingerprint = query.get('fp') || query.get('fingerprint') || (security === 'reality' ? 'chrome' : '');
      if (outbound.tls && fingerprint) outbound.tls.utls = { enabled: true, fingerprint };
      const transport = (query.get('type') || query.get('network') || 'tcp').toLowerCase();
      if (transport === 'ws') {
        const hostHeader = query.get('host') || query.get('authority');
        outbound.transport = { type: 'ws', path: query.get('path') || '/' };
        if (hostHeader) outbound.transport.headers = { Host: hostHeader };
      } else if (transport === 'grpc') {
        outbound.transport = { type: 'grpc', service_name: query.get('serviceName') || query.get('service_name') || '' };
      } else if (!['tcp', 'raw'].includes(transport) || !['', 'none'].includes(query.get('headerType') || '')) {
        return null;
      }
    }
    query.sort();
    return { raw: normalized, host, outbound, key: JSON.stringify([scheme, host, port, userInfo, uri.pathname || '/', [...query]]) };
  } catch {
    return null;
  }
}

export function cleanFeeds(feeds, limit = 200) {
  const candidates = new Map();
  const subnetCounts = new Map();
  for (const text of feeds) {
    let body = text.trim();
    const encoded = body.replace(/\s/g, '').replaceAll('-', '+').replaceAll('_', '/');
    if (!body.includes('://') && /^[a-z0-9+/]+={0,2}$/i.test(encoded)) {
      const decoded = Buffer.from(encoded, 'base64');
      if (decoded.toString('base64').replace(/=+$/, '') === encoded.replace(/=+$/, '')) {
        body = decoded.toString('utf8');
      }
    }
    for (const raw of body.split(/\r?\n/)) {
      const node = parseNode(raw.trim());
      if (!node) continue;
      const endpoint = JSON.stringify([node.outbound.type, node.host, node.outbound.server_port]);
      if (candidates.has(endpoint)) continue;

      if (isIP(node.host) === 4) {
        const subnet = node.host.slice(0, node.host.lastIndexOf('.'));
        const count = subnetCounts.get(subnet) ?? 0;
        if (count >= 2) continue;
        subnetCounts.set(subnet, count + 1);
      }

      candidates.set(endpoint, node);
      if (candidates.size === limit) return [...candidates.values()];
    }
  }
  return [...candidates.values()];
}
