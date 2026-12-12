import { test } from 'node:test';
import assert from 'node:assert/strict';
import { dockerMemoryBytes, dockerStatsSample } from './metrics.mjs';

test('normalizes Docker sample units and preserves unavailable values', () => {
  assert.equal(dockerMemoryBytes('1.5MiB / 1GiB'), 1572864);
  assert.equal(dockerMemoryBytes('2MB / 1GB'), 2000000);
  assert.equal(dockerMemoryBytes('--'), null);
  const sample = dockerStatsSample('{"CPUPerc":"12.3%","MemUsage":"2MiB / 1GiB"}');
  assert.equal(sample.cpu_percent, 12.3);
  assert.equal(sample.memory_bytes, 2097152);
  assert.equal(dockerStatsSample('{"CPUPerc":"--","MemUsage":"--"}').cpu_percent, null);
});
