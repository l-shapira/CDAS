export function dockerMemoryBytes(value) {
  const match = /^\s*([0-9]+(?:\.[0-9]+)?)\s*(B|kB|MB|GB|TB|KiB|MiB|GiB|TiB)\b/i.exec(value ?? '');
  if (!match) return null;
  const units = { b: 1, kb: 1000, mb: 1000 ** 2, gb: 1000 ** 3, tb: 1000 ** 4, kib: 1024, mib: 1024 ** 2, gib: 1024 ** 3, tib: 1024 ** 4 };
  const result = Number(match[1]) * units[match[2].toLowerCase()];
  return Number.isFinite(result) ? Math.round(result) : null;
}

export function dockerStatsSample(text) {
  const data = JSON.parse(text);
  const cpu = /^\s*([0-9]+(?:\.[0-9]+)?)%\s*$/.exec(data.CPUPerc ?? '');
  return { cpu_percent: cpu ? Number(cpu[1]) : null, memory_bytes: dockerMemoryBytes(data.MemUsage), observed_utc: new Date().toISOString() };
}
