import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm, rmdir, writeFile } from 'node:fs/promises';
import { createConnection, createServer } from 'node:net';
import { tmpdir, devNull } from 'node:os';
import path from 'node:path';
import { setTimeout as pause } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { maxNodeLength, parseNode, publicURL, resolvePublicHost } from './nodes.mjs';

const traceURL = 'https://www.cloudflare.com/cdn-cgi/trace';
const traceMaxBytes = 4096;

export function probeConfig(outbound, port) {
  return {
    log: { disabled: true },
    inbounds: [{ type: 'socks', tag: 'probe-in', listen: '127.0.0.1', listen_port: port }],
    outbounds: [outbound],
    route: { final: outbound.tag }
  };
}

function command(program, args, timeoutMs, maxOutput = 64) {
  return new Promise(resolve => {
    const child = spawn(program, args, { stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true });
    let stdout = '';
    child.stdout.on('data', data => {
      if (stdout.length < maxOutput) stdout += data.toString().slice(0, maxOutput - stdout.length);
    });
    const deadline = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.on('error', () => { clearTimeout(deadline); resolve(null); });
    child.on('close', code => { clearTimeout(deadline); resolve(code === 0 ? stdout.trim() : null); });
  });
}

export function parseTraceCountry(trace) {
  const country = /^loc=([A-Z]{2})\r?$/m.exec(trace || '')?.[1];
  return country && country !== 'XX' && country !== 'ZZ' ? country : null;
}

export async function checkProbeTools(singBox, curl = 'curl') {
  const [box, http] = await Promise.all([
    command(singBox, ['version'], 3000), command(curl, ['--disable', '--version'], 3000)
  ]);
  if (!box?.startsWith('sing-box version ') || !http?.startsWith('curl ')) {
    throw new Error('需要可用的 sing-box 和 curl');
  }
}

async function reservePort() {
  const server = createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  return port;
}

function canConnect(port) {
  return new Promise(resolve => {
    const socket = createConnection({ port, host: '127.0.0.1' });
    const finish = value => { socket.destroy(); resolve(value); };
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
    socket.setTimeout(100, () => finish(false));
  });
}

async function withDeadline(work, timeoutMs) {
  let timer;
  try {
    return await Promise.race([
      work,
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('连接超时')), timeoutMs); })
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export async function probeNode(node, endpoint, { singBox = 'sing-box', curl = 'curl' } = {}) {
  const url = publicURL(endpoint);
  const { address } = await withDeadline(resolvePublicHost(node.host), 2500);
  const port = await reservePort();
  const directory = await mkdtemp(path.join(tmpdir(), 'public-node-probe-'));
  const configFile = path.join(directory, 'sing-box.json');
  let child;
  let childDone;
  let childClosed = false;
  try {
    const config = probeConfig({ ...node.outbound, server: address }, port);
    await writeFile(configFile, JSON.stringify(config), { mode: 0o600, flag: 'wx' });
    if (await command(singBox, ['check', '-c', configFile], 2500) === null) return { alive: false };
    child = spawn(singBox, ['run', '-c', configFile], { stdio: 'ignore', windowsHide: true });
    childDone = new Promise(resolve => {
      child.once('error', () => { childClosed = true; resolve(); });
      child.once('close', () => { childClosed = true; resolve(); });
    });
    const socksArgs = [
      '--disable', '--noproxy', '', '--socks5-hostname', `127.0.0.1:${port}`,
      '--proto', '=https', '--connect-timeout', '4', '--silent'
    ];
    for (let attempt = 0; attempt < 20 && !childClosed; attempt++) {
      if (await canConnect(port)) {
        const status = await command(curl, [
          ...socksArgs, '--max-time', '8', '--output', devNull, '--write-out', '%{http_code}', '--url', url.href
        ], 9000);
        if (childClosed || status !== '204') return { alive: false };
        const trace = await command(curl, [
          ...socksArgs, '--max-time', '4', '--fail', '--max-filesize', String(traceMaxBytes), '--url', traceURL
        ], 4500, traceMaxBytes).catch(() => null);
        return { alive: true, country: parseTraceCountry(trace) };
      }
      await pause(50);
    }
    return { alive: false };
  } finally {
    if (child && !childClosed) {
      child.kill('SIGKILL');
      await childDone;
    }
    await rm(configFile, { force: true });
    await rmdir(directory);
  }
}

async function main() {
  let raw = '';
  for await (const chunk of process.stdin) {
    raw += chunk.toString('utf8');
    if (raw.length > maxNodeLength) throw new Error('输入超长');
  }
  const node = parseNode(raw.trim());
  if (!node) throw new Error('节点无效');
  const singBox = process.env.SING_BOX_BIN || 'sing-box';
  await checkProbeTools(singBox);
  return probeNode(node, process.env.PUBLIC_PROBE_URL, { singBox });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => ({ alive: false })).then(({ alive }) => {
    console.log(alive ? 'PROBE_OK' : 'PROBE_FAILED');
    if (!alive) process.exitCode = 1;
  });
}
