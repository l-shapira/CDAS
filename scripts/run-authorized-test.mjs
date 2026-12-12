import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createServer } from '../packages/mcp/dist/server.js';
import { loadConfig } from '../packages/mcp/dist/config.js';
import { ensureRuntimeStorage, applyRuntimeTempEnvironment, createRuntimeStorageContext } from '../packages/mcp/dist/runtime-paths.js';
import { join } from 'node:path';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { writeFileSync, existsSync } from 'node:fs';

const client = new Client({ name: 'authorized-full-test', version: '1' }, { capabilities: { elicitation: { form: {} } } });
client.setRequestHandler(ElicitRequestSchema, async request => {
  const content = {};
  for (const [key, field] of Object.entries(request.params.requestedSchema?.properties ?? {})) {
    content[key] = field.type === 'boolean' ? true : field.default ?? field.enum?.[0] ?? 'Proceed';
  }
  console.error('Authorized prompt:', request.params.message);
  return { action: 'accept', content };
});
process.env.CDAS_LOCAL_REVIEW = '1';
if (!process.env.NVD_ENV_FILE && existsSync('E:\\code-review\\nvd.env')) {
  process.env.NVD_ENV_FILE = 'E:\\code-review\\nvd.env';
}
const config = loadConfig([], process.env);
const paths = ensureRuntimeStorage({ temp: config.temp_dir, cache: config.cache_dir ?? join(config.temp_dir, 'cache'), scratch: config.scratch_dir ?? join(config.temp_dir, 'workspaces'), reports: config.reports_dir ?? join(config.temp_dir, 'reports'), memory: config.memory_dir });
applyRuntimeTempEnvironment(process.env, paths.temp);
process.env.CDAS_CACHE_ROOT = paths.cache;
Object.assign(config, { cache_dir: paths.cache, cache_root: paths.cache, scratch_dir: paths.scratch, reports_dir: paths.reports, runtime_storage: createRuntimeStorageContext(paths, config.source ?? 'application-defaults') });
const server = createServer(config);
const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
await server.connect(serverTransport);
await client.connect(clientTransport);
try {
  const denyArgs = process.argv.slice(4);
  const deny = denyArgs.length > 0 ? denyArgs : undefined;
  const root = process.argv[2] ?? process.cwd();
  console.error(`Starting CDAS full test on ${root}...`);
  const result = await client.callTool({
    name: 'cdas_test',
    arguments: {
      root,
      authorize: true,
      approve_download: true,
      ...(deny ? { deny } : {})
    }
  }, undefined, {
    timeout: 14400000,
    maxTotalTimeout: 14400000,
    onprogress: p => console.error(p.message ?? p.progress)
  });
  const outPath = process.argv[3] ?? join(paths.reports, 'full-cdas-test-result.json');
  writeFileSync(outPath, JSON.stringify(result, null, 2));
  console.log(JSON.stringify(result));
} finally {
  await client.close();
  await server.close();
}
