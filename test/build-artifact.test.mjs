import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { list } from 'tar';

test('the CLI builds a readable compressed frontend deployment archive offline', async t => {
  const cwd = mkdtempSync(join(tmpdir(), 'cars-build-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  writeFileSync(join(cwd, 'package.json'), JSON.stringify({ name: 'cars-test', private: true }));
  writeFileSync(join(cwd, 'deployment-info.json'), JSON.stringify({
    schema: 'bsv-app', schemaVersion: '1.0', frontend: {language: 'html'},
    configs: [{provider: 'CARS', name: 'fixture', deploy: ['frontend']}],
  }));
  mkdirSync(join(cwd, 'frontend'));
  writeFileSync(join(cwd, 'frontend', 'index.html'), '<title>fixture</title>');
  const cli = fileURLToPath(new URL('../dist/index.js', import.meta.url));
  const result = spawnSync(process.execPath, [cli, 'build', 'fixture'], {
    cwd, timeout: 15000, encoding: 'utf8',
    env: { ...process.env, npm_config_offline: 'true', npm_config_audit: 'false', npm_config_ignore_scripts: 'true' },
  });
  assert.equal(result.status, 0, result.stderr);
  const names = readdirSync(cwd);
  const artifacts = names.filter(name => /^cars_artifact_\d+\.tgz$/.test(name));
  assert.equal(artifacts.length, 1);
  assert.equal(names.some(name => name.startsWith('cars_tmp_build_')), false);
  const entries = [];
  await list({ file: join(cwd, artifacts[0]), onReadEntry: entry => entries.push(entry.path.replace(/^\.\//, '')) });
  assert.ok(entries.includes('deployment-info.json'));
  assert.ok(entries.includes('frontend/index.html'));
});
