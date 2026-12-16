import { readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import path from 'node:path';

const api = 'https://api.github.com/repos/android-xiao-jun/Shellsmith';
const hex = /^[a-f0-9]{64}$/;
const groups = ['original', 'baseline', 'protected'];
const states = ['通过', '失败', '未完成'];

export function validate(report, tag, count = 1000) {
  assert.equal(report.tag, tag);
  assert.equal(report.count, count);
  assert.equal(report.results.length, count);
  assert.match(report.commit, /^[a-f0-9]{40}$/);
  assert.equal(typeof report.infrastructure_ok, 'boolean');
  assert.ok(hex.test(report.archive_sha256) || (!report.infrastructure_ok && report.archive_sha256 === ''));
  const packages = new Set();
  let legacy = 0;
  const totals = Object.fromEntries(states.map(s => [s, 0]));
  for (const row of report.results) {
    assert.match(row.package, /^[A-Za-z]\w*(?:\.[A-Za-z]\w*)+$/);
    assert.ok(!packages.has(row.package) && Number.isSafeInteger(row.versionCode) && row.versionCode > 0);
    packages.add(row.package);
    assert.match(row.sha256, hex);
    assert.equal(typeof row.scenario, 'string');
    const apis = Object.keys(row.checks);
    assert.ok(apis.includes('35') && apis.every(api => ['28', '35'].includes(api)));
    if (row.checks[28]) legacy++;
    const values = Object.values(row.checks).flatMap(check => ['build', ...groups].map(key => check[key]));
    assert.ok(values.every(value => typeof value === 'string' && value.length > 0));
    const status = values.includes('未完成') ? '未完成' : values.every(x => x === '通过') ? '通过' : '失败';
    assert.equal(row.status, status);
    totals[status]++;
  }
  assert.equal(legacy, Math.min(5, count));
  assert.deepEqual(totals, report.totals);
  assert.equal(report.all_passed, report.infrastructure_ok && totals.通过 === count);
  return report;
}

// 只统计有证据完成的加固包步骤。失败阶段之前的步骤已通过，缺测不补算。
export function stages(rows) {
  const checks = rows.flatMap(row => Object.values(row.checks).map(c => ({
    built: c.build === '通过', step: c.protected, scenario: row.scenario !== '仅通用检查',
  })));
  const afterScenario = ['回前台', '二次冷启', '通过'];
  const afterLaunch = [...afterScenario, '界面检查', '运算', '引导翻页', '笔记搜索', '场景断言'];
  const stats = (label, group, passed) => ({ label, total: group.length, passed: group.filter(passed).length });
  return [
    stats('加固构建', checks, c => c.built),
    stats('安装', checks, c => c.step === '查找入口' || c.step === '首启' || afterLaunch.includes(c.step)),
    stats('首次启动', checks, c => afterLaunch.includes(c.step)),
    stats('专项场景', checks.filter(c => c.scenario), c => afterScenario.includes(c.step)),
  ];
}

export function comparison(rows) {
  const main = rows.map(row => row.checks[35]);
  const comparable = main.filter(c => c.build === '通过' && c.original === '通过' &&
    c.baseline === '通过' && !['未执行', '未完成'].includes(c.protected));
  return {
    built: main.filter(c => c.build === '通过').length,
    compared: comparable.length,
    passed: comparable.filter(c => c.protected === '通过').length,
  };
}

export function latestAsset(release) {
  const tag = release.tag_name;
  if (release.draft || !/^v\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/.test(tag)) return;
  const prefix = 'Shellsmith-lab-' + tag + '-';
  return release.assets.filter(a => a.name.startsWith(prefix) && /^\d+-\d+\.json$/.test(a.name.slice(prefix.length)))
    .sort((a, b) => b.created_at.localeCompare(a.created_at) || b.id - a.id)[0];
}

async function github(route, asset) {
  const headers = { Accept: asset ? 'application/octet-stream' : 'application/vnd.github+json' };
  if (process.env.GITHUB_TOKEN) headers.Authorization = 'Bearer ' + process.env.GITHUB_TOKEN;
  const response = await fetch(api + route, { headers, signal: AbortSignal.timeout(30000) });
  if (!response.ok) throw new Error('读取 Lab 报告失败，HTTP ' + response.status);
  const bytes = Buffer.from(await response.arrayBuffer());
  if (asset) {
    assert.equal(bytes.length, asset.size);
    assert.equal('sha256:' + createHash('sha256').update(bytes).digest('hex'), asset.digest);
  }
  return JSON.parse(bytes);
}

export async function buildLab(output, version) {
  const read = async name => JSON.parse(await readFile(new URL(name, import.meta.url), 'utf8'));
  const [releases, trial, plan, names] = await Promise.all([
    github('/releases?per_page=50'), read('lab-trial.json'), read('../lab/samples.json'), read('lab-names.json'),
  ]);
  const samples = plan.apps.map(app => ({ package: app.package, versionCode: app.version, name: names[app.package] }));
  assert.equal(new Set(samples.map(s => s.package)).size, 1000);
  const runs = [];
  async function save(report, id, date, trial = false) {
    const { results, ...summary } = report;
    const file = 'run-' + id + '.json';
    await writeFile(path.join(output, file), JSON.stringify(report));
    runs.push({ ...summary, id, file, date, trial, stages: stages(results), api35: comparison(results) });
  }
  // 仅构建时访问 GitHub。浏览器按所选版本加载本站静态文件。
  const recent = releases.filter(r => !r.draft).sort((a, b) => b.published_at.localeCompare(a.published_at));
  for (const release of recent) {
    const asset = latestAsset(release);
    if (!asset) continue;
    assert.ok(Number.isSafeInteger(asset.id) && asset.size <= 2_000_000);
    const data = await github('/releases/assets/' + asset.id, asset);
    const id = asset.name.match(/-(\d+)-\d+\.json$/)[1];
    await save(validate(data, release.tag_name), id, asset.created_at.slice(0, 10));
    if (runs.length === 12) break;
  }
  // 归档首次双系统试跑，独立于正式版统计和版本对比。
  await save(validate(trial, 'v1.12.1', 1), '49460332032', '2026-12-15', true);
  await writeFile(path.join(output, 'index.json'), JSON.stringify({ version, runs, samples }));
  const stable = runs.find(r => r.tag === version && !r.trial);
  const label = !stable ? '待全量测试' : !stable.infrastructure_ok ? '运行异常' : (stable.totals.通过 / 10) + '%';
  const color = !stable ? '#486378' : stable.all_passed ? '#107458' : '#a04418';
  const badge = `<svg xmlns="http://www.w3.org/2000/svg" width="158" height="20" role="img" aria-label="兼容性 ${label}">
    <path fill="#45515b" d="M0 0h80v20H0z"/><path fill="${color}" d="M80 0h78v20H80z"/>
    <g text-anchor="middle" fill="white" font-family="sans-serif" font-size="11"><text x="40" y="14">兼容性测试</text><text x="119" y="14">${label}</text></g></svg>`;
  await writeFile(path.join(output, 'badge.svg'), badge);
}
