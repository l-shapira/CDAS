import { describe, expect, it } from 'vitest';
import { readFileSync, cpSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ENV_DEFAULTS } from '@cdas/runner';
import { fixtureRepo, testTempPath } from '../../store/test/helpers.js';
import { createServer } from '../src/server.js';
import { NO_CONFIG } from '../src/config.js';

describe.skipIf(process.env.CDAS_INTEGRATION !== '1')('production acquisition failure evidence', () => {
  it('rejects downloaded bytes that disagree with the repository lock before project execution', async ({ signal }) => {
    const files = {
      'package.json': JSON.stringify({ name: 'bad-integrity', version: '1.0.0', engines: { node: ENV_DEFAULTS.node.version }, dependencies: { semver: '7.7.3' }, scripts: { build: 'node app.js' } }),
      'package-lock.json': JSON.stringify({ name: 'bad-integrity', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'bad-integrity', version: '1.0.0', dependencies: { semver: '7.7.3' }, engines: { node: ENV_DEFAULTS.node.version } }, 'node_modules/semver': { version: '7.7.3', resolved: 'https://registry.npmjs.org/semver/-/semver-7.7.3.tgz', integrity: `sha512-${Buffer.alloc(64).toString('base64')}` } } }),
      'app.js': 'throw Error("project command must not run after acquisition rejection");',
    };
    const root = fixtureRepo(files);
    const server = createServer({ ...NO_CONFIG, memory_dir: testTempPath(import.meta.url, 'memory'), cache_dir: process.env.CDAS_CACHE_ROOT!, setup: { downloads: 'registry_only', dependency_source: 'download_pinned', logging: 'on', toolchain_updates: 'off' } });
    const [a, b] = InMemoryTransport.createLinkedPair(); await server.connect(a);
    const client = new Client({ name: 'dede-acquisition-acceptance', version: '1' }); await client.connect(b);
    try {
      const response = await client.callTool({ name: 'cdas_build', arguments: { root, authorize: true, approve_download: true } }, undefined, { timeout: 600000, signal });
      const result = JSON.parse((response.content as Array<{ text: string }>)[0]!.text);
      expect(result.status, JSON.stringify(result)).toBe('BLOCKED');
      expect(result.reasons.join(' ')).toMatch(/DIGEST_MISMATCH|integrity|digest mismatch/i);
      expect(result.commands).toEqual([]);
      expect(result.environment_specification_error).toBeUndefined();
      const bundle = JSON.parse(readFileSync(result.environment_specification.final, 'utf8'));
      expect(bundle.document.reconciliation.observations).toEqual([]);
      const stop = JSON.parse(readFileSync(join(dirname(result.environment_specification.final), 'attempts/host-stop.json'), 'utf8'));
      expect(stop).toMatchObject({ authority: 'CDAS', status: 'BLOCKED' });
      for (const [path, content] of Object.entries(files)) expect(readFileSync(join(root, path), 'utf8')).toBe(content);
      if (process.env.DEDE_ACCEPTANCE_EVIDENCE) {
        const destination = join(process.env.DEDE_ACCEPTANCE_EVIDENCE, 'acquisition-failure'); mkdirSync(destination, { recursive: true });
        cpSync(dirname(result.environment_specification.final), join(destination, 'bundle'), { recursive: true });
        writeFileSync(join(destination, 'response.json'), JSON.stringify(result, null, 2));
      }
    } finally { await client.close(); await server.close(); }
  }, 660000);
});
