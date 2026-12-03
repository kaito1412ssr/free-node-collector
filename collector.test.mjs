import assert from 'node:assert/strict';
import { test } from 'node:test';
import { collect, publication } from './collector.mjs';
import { cleanFeeds, parseNode, publicURL, resolvePublicHost } from './nodes.mjs';
import { parseTraceCountry, probeConfig } from './probe.mjs';

const fixtureID = '11111111-1111-4111-8111-111111111111';
const publicKey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const reality = `vless://${fixtureID}@edge.example.test:443?security=reality&pbk=${publicKey}&sid=a1&spx=%2Fkeep&type=grpc&serviceName=relay&flow=xtls-rprx-vision&fp=firefox&sni=origin.example.test#合成甲`;
const hy2 = 'hy2://fixture%3Apass%2Bword@quic.example.test:8443/?insecure=1&sni=origin.example.test&obfs=salamander&obfs-password=fixture%2Bonly#合成乙';

test('text and Base64 feeds retain the first connection configuration for each endpoint', () => {
  const duplicatesAndInvalid = [
    reality.replace('#合成甲', '#Duplicate'),
    hy2.replace('hy2:', 'hysteria2:'),
    reality.replace('sid=a1', 'sid=a3'),
    reality.replace('edge.example.test', '127.1'),
    reality.replace('edge.example.test', '[::ffff:7f00:1]'),
    reality.replace('edge.example.test', 'invalid-sid.example.test').replace('sid=a1', 'sid=not-a-short-id'),
    'vless://bad@invalid-uuid.example.test:443',
    'ss://unsupported.example.test:443',
    '203.0.113.10:443',
    'https://source.example.test/other.txt'
  ];
  const data = [reality, hy2].join('\r\n');
  const candidates = cleanFeeds([Buffer.from(data).toString('base64url'), duplicatesAndInvalid.join('\n')]);
  assert.deepEqual(candidates.map(node => node.raw), [reality, hy2]);
  assert.deepEqual(cleanFeeds([data], 1).map(node => node.raw), [reality]);
});

test('cleanFeeds deduplicates by scheme, host and port regardless of credentials and parameters', () => {
  const first = `vless://${fixtureID}@8.8.8.8:443/first?security=tls&type=ws&path=%2Ffirst#First`;
  const variant = 'vless://22222222-2222-4222-8222-222222222222@8.8.8.8/second?security=tls&type=grpc&serviceName=second#Variant';
  const otherScheme = 'hy2://fixture@8.8.8.8:443';
  const otherPort = first.replace(':443/', ':8443/');

  assert.ok(parseNode(variant));
  assert.deepEqual(cleanFeeds([first, variant]).map(node => node.raw), [first]);
  assert.deepEqual(cleanFeeds([first, variant, otherScheme]).map(node => node.raw), [first, otherScheme]);
  assert.deepEqual(cleanFeeds([first, variant, otherPort]).map(node => node.raw), [first, otherPort]);
});

test('cleanFeeds limits each IPv4 /24 to the first two distinct candidates across feeds', () => {
  const first = `vless://${fixtureID}@8.8.8.1:443?security=tls`;
  const second = 'hy2://fixture@8.8.8.2:443';
  const third = `vless://${fixtureID}@8.8.8.3:8443?security=tls`;
  const adjacent = `vless://${fixtureID}@8.8.9.1:443?security=tls`;

  const nodes = cleanFeeds([first, [second, third, adjacent].join('\n')]);
  assert.deepEqual(nodes.map(node => node.raw), [first, second, adjacent]);
});

test('VLESS without TLS or REALITY is rejected', () => {
  const base = `vless://${fixtureID}@edge.example.test:443`;
  assert.equal(parseNode(base), null);
  assert.equal(parseNode(`${base}?security=`), null);
  assert.equal(parseNode(`${base}?security=none`), null);
  assert.ok(parseNode(`${base}?security=tls`));
  assert.ok(parseNode(reality));
});

test('raw spaces and tabs are normalized in remarks while the connection URI stays strict', () => {
  const link = reality.split('#')[0];
  const raw = `${link}# \t🇭🇰 HK Public\tRelay %7C 01 \t`;
  const parsed = parseNode(raw);
  assert.equal(parsed?.raw, `${link}#🇭🇰%20HK%20Public%20Relay%20%7C%2001`);
  assert.equal(parsed.key, parseNode(reality).key);
  assert.equal(decodeURIComponent(new URL(parsed.raw).hash.slice(1)), '🇭🇰 HK Public Relay | 01');
  assert.equal(parseNode(raw.replace('edge.example.test', 'edge.\texample.test')), null);
  assert.equal(parseNode(raw.replace('serviceName=relay', 'serviceName=re lay')), null);
});

test('safety filtering rejects private network targets and mixed DNS replies', async () => {
  for (const url of [
    'http://source.example.test/list', 'https://user:pass@source.example.test/list',
    'https://127.1/list', 'https://[::1]/list', 'https://host.internal/list',
    'https://192.168.10.1/list', 'https://198.18.0.1/list'
  ]) assert.throws(() => publicURL(url));

  await assert.rejects(resolvePublicHost('source.example.test', async () => [
    { address: '8.8.8.8', family: 4 }, { address: 'fe80::1', family: 6 }
  ]));
  assert.deepEqual(await resolvePublicHost('source.example.test', async () => [
    { address: '2606:4700:4700::1111', family: 6 }, { address: '8.8.8.8', family: 4 }
  ]), { address: '8.8.8.8', family: 4 });
});

test('probe configuration contains one outbound and retains REALITY and Hysteria2 parameters', () => {
  const [r, h] = cleanFeeds([[reality, hy2].join('\n')]);
  const config = probeConfig(r.outbound, 32600);
  assert.deepEqual(config.inbounds, [{ type: 'socks', tag: 'probe-in', listen: '127.0.0.1', listen_port: 32600 }]);
  assert.equal(config.outbounds.length, 1);
  assert.equal(config.route.final, 'candidate');
  assert.deepEqual(r.outbound.transport, { type: 'grpc', service_name: 'relay' });
  assert.equal(r.outbound.flow, 'xtls-rprx-vision');
  assert.deepEqual(r.outbound.tls, {
    enabled: true, server_name: 'origin.example.test',
    reality: { enabled: true, public_key: publicKey, short_id: 'a1' },
    utls: { enabled: true, fingerprint: 'firefox' }
  });
  assert.equal(h.outbound.password, 'fixture:pass+word');
  assert.deepEqual(h.outbound.obfs, { type: 'salamander', password: 'fixture+only' });
  assert.deepEqual(h.outbound.tls, { enabled: true, server_name: 'origin.example.test', insecure: true });
  assert.deepEqual(cleanFeeds([`${hy2.replace('#', '&pinSHA256=fixture#')}`]), []);
});

test('the Cloudflare trace yields a country code only from a valid loc field', () => {
  const trace = 'fl=fixture\r\nh=www.cloudflare.com\r\nip=203.0.113.10\r\ncolo=NRT\r\nsliver=none\r\nloc=JP\r\ntls=TLSv1.3\r\n';
  assert.equal(parseTraceCountry(trace), 'JP');
  for (const invalid of [null, 'colo=NRT', 'loc=JPN', 'loc=T1', 'loc=XX', 'loc=ZZ', 'other=loc=JP']) {
    assert.equal(parseTraceCountry(invalid), null);
  }
});

test('publication includes live nodes with or without a country and neither format contains bare URI whitespace', async () => {
  const sources = ['https://one.example.test/feed', 'https://two.example.test/feed'];
  const endpoint = 'https://check.example.test/generate_204';
  const labelled = reality.replace('#合成甲', '# 🇭🇰 |HK| Public\tRelay ');
  const unlabelled = hy2.replace('#合成乙', '# Public\tQUIC ');
  const down = reality.replace('edge.example.test', 'down.example.test');
  const observed = [];
  const alive = await collect({
    sources,
    endpoint,
    async fetchSource(url) {
      if (url === sources[0]) return [labelled, unlabelled, down].join('\r\n');
      throw new Error('synthetic unavailable source');
    },
    async probe(node, url) {
      assert.equal(url.href, endpoint);
      observed.push(node.outbound.type);
      if (node.host === 'down.example.test') return { alive: false };
      return { alive: true, country: node.outbound.type === 'vless' ? 'JP' : null };
    }
  });
  assert.deepEqual(observed, ['vless', 'hysteria2', 'vless']);
  assert.equal(alive.length, 2);
  assert.equal(decodeURIComponent(new URL(alive[0]).hash.slice(1)), '[JP] |JP| 🇭🇰 |HK| Public Relay');
  assert.equal(alive[1], hy2.replace('#合成乙', '#Public%20QUIC'));
  const result = publication(alive);
  const decoded = Buffer.from(result['alive_b64.txt'], 'base64').toString();
  assert.equal(result['alive.txt'], `${alive.join('\n')}\n`);
  assert.equal(decoded, result['alive.txt']);
  assert.match(result['alive_b64.txt'], /^[A-Za-z0-9+/]+={0,2}\n$/);
  for (const line of decoded.trimEnd().split('\n')) {
    assert.doesNotMatch(line, /[\s\u0000-\u001f\u007f]/);
    assert.equal(parseNode(line)?.raw, line);
  }
  assert.deepEqual(publication([]), { 'alive.txt': '', 'alive_b64.txt': '' });
  await assert.rejects(collect({
    sources, endpoint, async fetchSource() { throw new Error('fixture'); }
  }), /全部公共来源读取失败/);
});
