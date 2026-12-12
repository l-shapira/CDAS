import { it, expect } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { join } from 'node:path';
import { createServer } from '../src/server.js';
import { fixtureRepo, tempDir } from '../../repo-intel/test/fixtures.js';

it('normal MCP environment planning carries unresolved DEDE requirements forward without blocking applicable planning', async () => {
  const root = fixtureRepo({ 'package.json': JSON.stringify({ dependencies: { local: 'file:./missing' } }), 'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: {} }) });
  const storage = tempDir('input-mcp');
  const server = createServer({ cache_dir: join(storage, 'cache'), scratch_dir: join(storage, 'scratch'), memory_dir: join(storage, 'memory') } as Parameters<typeof createServer>[0]);
  const client = new Client({ name: 'review-client', version: '1' });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  try {
    const registered = await client.listTools();
    for (const name of ['cdas_environment_plan', 'cdas_build', 'cdas_test']) {
      const tool = registered.tools.find(candidate => candidate.name === name);
      expect(tool, `${name} must be registered`).toBeTruthy();
      expect(tool!.inputSchema.properties).not.toHaveProperty('discovery_input');
    }
    const response = await client.callTool({ name: 'cdas_environment_plan', arguments: { root } });
    const value = JSON.parse((response.content as { text: string }[])[0]!.text);
    expect(response.isError).not.toBe(true);
    expect(value.discovery_evidence).toMatchObject({ status: 'AVAILABLE', engine: '@cdas/dede' });
    expect(value.discovery_evidence).toHaveProperty('host.properties.os.status', 'available');
    expect(value.discovery_evidence).toHaveProperty('host.properties.os.value.value', process.platform);
    expect(value.resolution.units).toHaveLength(1);
    expect(JSON.stringify(value)).toContain('unresolved');
    expect(value).not.toHaveProperty('questions');
    expect(value).not.toHaveProperty('continuation');
    expect(JSON.stringify(value)).not.toContain('INPUT_REQUIRED');
  } finally { await client.close(); await server.close(); }
}, 60000);
