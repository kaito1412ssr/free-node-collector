import { randomUUID } from 'node:crypto';
import { mkdir, rename, rm, writeFile } from 'node:fs/promises';
import https from 'node:https';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { cleanFeeds, maxNodeLength, publicURL, resolvePublicHost } from './nodes.mjs';
import { checkProbeTools, probeNode } from './probe.mjs';

const maxSources = 8;
const maxBytes = 1024 * 1024;

async function download(input, signal = AbortSignal.timeout(5000)) {
  let url = publicURL(input);
  for (let redirect = 0; redirect <= 2; redirect++) {
    const result = await new Promise((resolve, reject) => {
      const request = https.get(url, {
        signal,
        agent: false,
        headers: { Accept: 'text/plain, application/octet-stream', 'User-Agent': 'Public-Node-Collector/1.0' },
        lookup(host, options, callback) {
          resolvePublicHost(host).then(({ address, family }) => {
            if (options.all) callback(null, [{ address, family }]);
            else callback(null, address, family);
          }, callback);
        }
      }, response => {
        response.on('error', reject);
        if ([301, 302, 303, 307, 308].includes(response.statusCode) && response.headers.location) {
          response.destroy();
          resolve({ location: response.headers.location });
          return;
        }
        if (response.statusCode !== 200 || Number(response.headers['content-length']) > maxBytes) {
          response.destroy();
          reject(new Error('公共来源响应不可用'));
          return;
        }
        let bytes = 0;
        const chunks = [];
        response.on('data', chunk => {
          bytes += chunk.length;
          if (bytes > maxBytes) response.destroy(new Error('公共来源超过大小限制'));
          else chunks.push(chunk);
        });
        response.on('end', () => {
          try {
            resolve({ body: new TextDecoder('utf8', { fatal: true }).decode(Buffer.concat(chunks)) });
          } catch (error) {
            reject(error);
          }
        });
      });
      request.on('error', reject);
    });
    if (!result.location) return result.body;
    url = publicURL(new URL(result.location, url));
  }
  throw new Error('公共来源重定向次数过多');
}

function withExitCountry(raw, country) {
  if (!/^[A-Z]{2}$/.test(country || '')) return raw;
  const hashIndex = raw.indexOf('#');
  const body = hashIndex === -1 ? raw : raw.slice(0, hashIndex);
  const remark = hashIndex === -1 ? '' : raw.slice(hashIndex + 1);
  // P2 gives the pipe-delimited code priority over country hints in the original remark.
  const prefix = encodeURIComponent(`[${country}] |${country}|`);
  const tagged = `${body}#${prefix}${remark ? `%20${remark}` : ''}`;
  return tagged.length <= maxNodeLength ? tagged : raw;
}

export async function collect({ sources, endpoint, fetchSource = download, probe = probeNode, onSourcesReady, probeOptions }) {
  const urls = [...new Set(sources.map(source => publicURL(source).href))];
  if (urls.length < 1 || urls.length > maxSources) throw new Error('请设置 1 至 8 个已获准公开的 HTTPS 来源');
  const probeURL = publicURL(endpoint);
  const results = await Promise.allSettled(urls.map(url => fetchSource(url)));
  const successful = results.filter(result => result.status === 'fulfilled');
  if (successful.length === 0) throw new Error('全部公共来源读取失败');
  const nodes = cleanFeeds(successful.map(result => result.value));
  onSourcesReady?.({ read: successful.length, total: urls.length, candidates: nodes.length });
  const alive = [];
  for (let i = 0; i < nodes.length; i += 4) {
    const batch = nodes.slice(i, i + 4);
    const statuses = await Promise.allSettled(batch.map(node => probe(node, probeURL, probeOptions)));
    statuses.forEach((result, index) => {
      if (result.status !== 'fulfilled') return;
      const status = result.value;
      if (status === true || status?.alive === true) {
        alive.push(withExitCountry(batch[index].raw, status.country));
      }
    });
  }
  return alive;
}

export function publication(lines) {
  const plain = lines.length > 0 ? `${lines.join('\n')}\n` : '';
  return { 'alive.txt': plain, 'alive_b64.txt': plain ? `${Buffer.from(plain, 'utf8').toString('base64')}\n` : '' };
}

async function writeOutput(lines) {
  const directory = path.resolve('output');
  await mkdir(directory, { recursive: true });
  for (const [name, body] of Object.entries(publication(lines))) {
    const destination = path.join(directory, name);
    const stage = `${destination}.${randomUUID()}.tmp`;
    try {
      await writeFile(stage, body, { flag: 'wx' });
      await rename(stage, destination);
    } finally {
      await rm(stage, { force: true });
    }
  }
}

async function main(env) {
  const sources = String(env.PUBLIC_SOURCE_URLS || '').split(/\r?\n/).map(line => line.trim())
    .filter(line => line && !line.startsWith('#'));
  const singBox = env.SING_BOX_BIN || 'sing-box';
  await checkProbeTools(singBox);
  const alive = await collect({
    sources,
    endpoint: env.PUBLIC_PROBE_URL,
    probeOptions: { singBox },
    onSourcesReady({ read, total, candidates }) {
      console.log(`已读取 ${read}/${total} 个来源，待测 ${candidates} 条。`);
    }
  });
  await writeOutput(alive);
  console.log(`通过代理 HTTPS 检查 ${alive.length} 条，已生成两份订阅。`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.env).catch(() => {
    console.error('采集失败，请检查公开来源、健康检查地址和本地运行环境。');
    process.exitCode = 1;
  });
}
