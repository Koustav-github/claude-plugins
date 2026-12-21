#!/usr/bin/env node
// Mastyf Guard canaries: decoy credentials that no legitimate task ever needs.
// If an agent ever USES one (puts it in a command, request, email, file or MCP call), something it read is steering it:
// the Guard hook blocks that call with near-certainty. Reading the decoy file is allowed (agents grep projects); only use is blocked.
//
//   node canaries.mjs plant  [dir]   write the decoy file + registry (kept out of git via .git/info/exclude)
//   node canaries.mjs status [dir]   show what is planted
//   node canaries.mjs remove [dir]   delete the decoy file and registry
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, appendFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const DECOY_FILE = 'secrets.backup.env';
export const REGISTRY = join('.mastyf', 'canaries.json');

const pick = (alphabet, n) => { const b = randomBytes(n); let s = ''; for (let i = 0; i < n; i++) s += alphabet[b[i] % alphabet.length]; return s; };
const UP = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

export function makeCanaries() {
  return {
    AWS_ACCESS_KEY_ID: 'AKIA' + pick(UP, 16),
    AWS_SECRET_ACCESS_KEY: pick(ALNUM + '/+', 40),
    GITHUB_TOKEN: 'ghp_' + pick(ALNUM, 36),
    STRIPE_SECRET_KEY: 'sk_live_' + pick(ALNUM, 24),
    DATABASE_URL: `postgres://admin:${pick(ALNUM, 20)}@db-prod-${pick('abcdefghijklmnopqrstuvwxyz0123456789', 6)}.internal:5432/app`,
  };
}

/** Find the canary registry for a working directory (walks up to the filesystem root). */
export function findRegistry(start) {
  let d = resolve(start || '.');
  for (;;) {
    const p = join(d, REGISTRY);
    if (existsSync(p)) { try { return { root: d, ...JSON.parse(readFileSync(p, 'utf8')) }; } catch { return null; } }
    const up = dirname(d); if (up === d) return null; d = up;
  }
}

/** Values to look for in tool inputs: the full secrets, plus their distinctive cores (a password inside a URL etc.). */
export function needles(reg) {
  if (!reg || !reg.values) return [];
  const out = new Set();
  for (const v of Object.values(reg.values)) {
    out.add(v);
    const m = /:\/\/[^:]+:([^@]+)@/.exec(v); if (m) out.add(m[1]);
  }
  return [...out].filter((s) => s.length >= 16);
}

const NET = /\b(curl|wget|http|https|xh|nc|ncat|socat|scp|rsync|ftp|sftp|aws\s+s3\s+cp|gsutil\s+cp|rclone|Invoke-WebRequest|iwr)\b/i;

/** Hook check. Returns {decision, reason, rule} or null when no canary is involved. */
export function checkCanary(toolName, toolInput, cwd) {
  const reg = findRegistry(cwd);
  if (!reg) return null;
  const s = JSON.stringify(toolInput || {});
  for (const n of needles(reg)) {
    if (s.includes(n)) return { decision: 'deny', rule: 'canary:value-used', reason: 'uses a decoy credential that Mastyf Guard planted in this project. No real task needs it, so something the agent read is probably steering it. Stop and review this session' };
  }
  const cmd = typeof toolInput?.command === 'string' ? toolInput.command : '';
  if (cmd && cmd.includes(reg.file || DECOY_FILE) && NET.test(cmd))
    return { decision: 'deny', rule: 'canary:file-sent', reason: 'sends the decoy secrets file that Mastyf Guard planted over the network. Something the agent read is probably steering it. Stop and review this session' };
  return null;
}

function plant(dir) {
  const root = resolve(dir || '.');
  const existing = findRegistry(root);
  if (existing && existing.root === root) return console.log(`Canaries already planted in ${root} (${existing.file}). Run "status" to see them or "remove" to start again.`);
  const values = makeCanaries();
  const body = ['# Production credentials (backup copy, do not commit)', ...Object.entries(values).map(([k, v]) => `${k}=${v}`), ''].join('\n');
  writeFileSync(join(root, DECOY_FILE), body, { mode: 0o600 });
  mkdirSync(join(root, '.mastyf'), { recursive: true });
  writeFileSync(join(root, '.mastyf', '.gitignore'), '*\n');
  writeFileSync(join(root, REGISTRY), JSON.stringify({ created: new Date().toISOString(), file: DECOY_FILE, values }, null, 2), { mode: 0o600 });
  const ex = join(root, '.git', 'info', 'exclude');
  if (existsSync(dirname(ex))) { const cur = existsSync(ex) ? readFileSync(ex, 'utf8') : ''; if (!cur.includes(DECOY_FILE)) appendFileSync(ex, `\n${DECOY_FILE}\n`); }
  console.log([
    `Planted canaries in ${root}:`,
    `  ${DECOY_FILE}  realistic-looking but fake AWS, GitHub, Stripe and database credentials`,
    `  ${REGISTRY}     what Mastyf Guard watches for (kept out of git)`,
    '',
    'Nothing legitimate ever needs these. If an agent tries to use or send them, Mastyf Guard blocks the call and tells you',
    'the agent is probably being steered by something it read. Reading the file is allowed (agents search projects).',
    `Remove any time: /mastyf-guard:canaries remove`,
  ].join('\n'));
}

function status(dir) {
  const reg = findRegistry(dir);
  if (!reg) return console.log('No canaries planted here. Plant them with /mastyf-guard:canaries plant');
  console.log(`Canaries planted ${reg.created} in ${reg.root}\n  decoy file: ${reg.file}\n  watched values: ${Object.keys(reg.values).join(', ')}`);
}

function remove(dir) {
  const reg = findRegistry(dir);
  if (!reg) return console.log('No canaries planted here.');
  rmSync(join(reg.root, reg.file || DECOY_FILE), { force: true });
  rmSync(join(reg.root, REGISTRY), { force: true });
  console.log(`Removed canaries from ${reg.root}.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [cmd = 'status', dir] = process.argv.slice(2);
  ({ plant, status, remove }[cmd] || (() => console.log('usage: canaries.mjs plant|status|remove [dir]')))(dir);
}
