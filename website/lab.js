const byId = id => document.getElementById(id);
const element = (tag, text, name) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (name) node.className = name;
  return node;
};
const read = async file => {
  const response = await fetch(new URL(file, location.href));
  if (!response.ok) throw new Error('无法加载报告');
  return response.json();
};
const systems = [[35, 'Android 15'], [28, 'Android 9']];
const groups = [['original', '原包'], ['baseline', '仅重签'], ['protected', '加固包']];
let names;
const tone = state => state === '通过' ? 'pass' : ['未执行', '未完成'].includes(state) ? 'missing' : 'fail';
const pageSize = 20;
const picker = byId('version');
const filter = byId('status');
let index, current, rows, previous, catalog = false, page = 0, request = 0;

function category(row) {
  const c = row.checks[35];
  if (Object.values(c).includes('未完成')) return '设备缺测';
  if (c.build !== '通过') return '构建未通过';
  if (c.original !== '通过' || c.baseline !== '通过') return '对照组异常';
  return c.protected === '通过' ? '有效对照通过' : '仅加固包异常';
}

function overview() {
  const { trial, totals, all_passed, count, infrastructure_ok, tag, date, id, file, commit } = current;
  const result = !infrastructure_ok ? '运行异常' : all_passed ? '通过' : '未全部通过';
  const color = all_passed ? 'pass' : infrastructure_ok ? 'fail' : 'missing';
  byId('verdict').textContent = (trial ? '试跑' : '全量回归') + result;
  byId('verdict').parentElement.className = 'verdict ' + color;
  byId('symbol').setAttribute('d', all_passed ? 'm12 21 6 6 11-12' : 'M20 13v10m0 6v.5');
  byId('coverage').textContent = trial ? '仅测试 OpenCalc，不计入全量通过率。' :
    count.toLocaleString('zh-CN') + ' 款应用，通过率 ' + (totals.通过 * 100 / count).toFixed(1) + '%';
  byId('metrics').replaceChildren(...Object.entries(totals).map(([key, value]) => {
    const item = element('div');
    item.append(element('strong', value.toLocaleString()), element('span', key, tone(key)));
    return item;
  }));
  byId('systems').replaceChildren(...systems.map(([api, name]) => {
    const checks = rows.map(row => row.checks[api]).filter(Boolean);
    const tr = element('tr');
    const th = element('th', name);
    th.scope = 'row';
    tr.append(th);
    for (const [key] of groups) {
      const n = checks.filter(check => check[key] === '通过').length;
      const td = element('td');
      td.append(element('span', n + ' / ' + checks.length, n === checks.length ? 'pass' : 'fail'));
      tr.append(td);
    }
    return tr;
  }));
  byId('breakdown').replaceChildren(...current.stages.map(({ label, total, passed }) => {
    const item = element('div');
    const rate = total ? (100 * passed / total).toFixed(1) + '%' : '无用例';
    item.append(element('span', label), element('strong', rate), element('small', passed + ' / ' + total));
    return item;
  }));
  const { built, passed, compared } = current.api35;
  const fraction = (n, d) => d ? (100 * n / d).toFixed(1) + '% · ' + n + ' / ' + d : '无有效对照';
  const stats = [
    ['构建通过率', fraction(built, count), '构建通过'],
    ['有效对照通过率', fraction(passed, compared), '有效对照通过'],
    ...['仅加固包异常', '对照组异常', '设备缺测'].map(key => [key, rows.filter(r => category(r) === key).length + ' 款', key]),
  ];
  byId('comparison').replaceChildren(...stats.map(([name, value, key]) => {
    const item = element('button');
    item.append(element('span', name), element('strong', value));
    item.onclick = () => {
      switchList(false);
      filter.value = key;
      list();
      filter.focus();
    };
    return item;
  }));
  byId('metadata').textContent = tag + '　' + date + '　' + commit.slice(0, 7);
  byId('run').href = 'https://github.com/android-xiao-jun/Shellsmith/actions/runs/' + id;
  byId('json').href = file;
  byId('results').querySelector('span').textContent = count.toLocaleString('zh-CN');
  byId('catalog').querySelector('span').textContent = index.samples.length.toLocaleString();
  const full = index.runs.filter(run => !run.trial);
  byId('history').hidden = full.length < 2;
  byId('bars').replaceChildren(...full.reverse().map(run => {
    const button = element('button');
    const percentage = (100 * run.totals.通过 / run.count).toFixed(1);
    const track = element('i');
    track.style.setProperty('--rate', percentage + '%');
    button.append(element('span', run.tag), track, element('strong', run.infrastructure_ok ? percentage + '%' : '运行异常'));
    button.setAttribute('aria-pressed', run === current);
    button.onclick = () => { picker.value = run.id; selectRun(); };
    return button;
  }));
}

function application(row) {
  const block = element('article', undefined, 'app');
  const head = element('div', undefined, 'identity');
  const title = element('div');
  title.append(element('h3', names[row.package] || row.package));
  if (names[row.package]) title.append(element('code', row.package));
  head.append(title, element('span', 'versionCode ' + row.versionCode));
  block.append(head);
  if (catalog) return block;
  if (row.change) head.append(element('span', row.change, 'change'));
  head.append(element('b', row.status, tone(row.status)));
  const detail = element('div', undefined, 'stages');
  for (const [api, label] of systems) {
    const check = row.checks[api];
    if (!check) continue;
    const line = element('div');
    line.append(element('strong', label));
    for (const [key, name] of [['build', '构建'], ...groups]) {
      const state = check[key];
      const item = element('span', name);
      item.append(element('b', tone(state) === 'fail' ? state + '失败' : state, tone(state)));
      line.append(item);
    }
    detail.append(line);
    const reasons = row.diagnostics?.[api];
    if (reasons) {
      const labels = [['build', '构建'], ...groups].filter(([key]) => reasons[key])
        .map(([key, name]) => name + ' · ' + reasons[key]);
      if (labels.length) detail.append(element('p', labels.join('　'), 'diagnostics'));
    }
  }
  block.append(detail, element('p', '测试场景　' + row.scenario));
  return block;
}

function list() {
  const query = byId('query').value.trim().toLowerCase();
  const matches = (catalog ? index.samples : rows).filter(row =>
    (catalog || !filter.value || row.status === filter.value || row.change === filter.value || category(row) === filter.value ||
      (filter.value === '构建通过' && row.checks[35].build === '通过')) &&
    (row.package + ' ' + (names[row.package] || '') + ' ' + Object.values(row.diagnostics || {}).flatMap(Object.values).join(' ')).toLowerCase().includes(query));
  const start = page * pageSize;
  byId('matches').textContent = '共 ' + matches.length.toLocaleString() + ' 款';
  byId('rows').replaceChildren(...matches.slice(start, start + pageSize).map(application));
  if (!matches.length) byId('rows').append(element('p', '没有匹配的应用，请调整关键词或筛选条件。', 'empty'));
  byId('paging').hidden = matches.length <= pageSize;
  byId('prev').disabled = page === 0;
  byId('next').disabled = start + pageSize >= matches.length;
  byId('page').textContent = (page + 1) + ' / ' + Math.ceil(matches.length / pageSize);
}

function switchList(showCatalog) {
  catalog = showCatalog;
  for (const id of ['results', 'catalog']) byId(id).setAttribute('aria-pressed', (id === 'catalog') === catalog);
  filter.hidden = catalog;
  filter.value = '';
  for (const option of [...filter.options].slice(-2)) option.hidden = !previous;
  byId('scope').textContent = catalog ? '当前固定的 F-Droid 样本，入选清单不代表已通过测试。' :
    previous ? '与 ' + previous.tag + ' 对比，仅统计原包摘要和测试范围一致的应用。' : '';
  byId('scope').hidden = !byId('scope').textContent;
  byId('query').value = '';
  page = 0;
  list();
}

function failure() {
  byId('dashboard').hidden = true;
  byId('notice').textContent = '暂时无法读取测试报告，请刷新页面或查看 ';
  const link = element('a', 'GitHub Releases');
  link.href = 'https://github.com/android-xiao-jun/Shellsmith/releases';
  byId('notice').append(link);
}

async function selectRun() {
  const token = ++request;
  const i = index.runs.findIndex(r => r.id === picker.value);
  const run = index.runs[i];
  const prior = index.runs.slice(i + 1).find(r => !r.trial);
  byId('dashboard').hidden = true;
  byId('notice').textContent = '正在读取测试报告…';
  try {
    const [data, before] = await Promise.all([read(run.file), prior && read(prior.file)]);
    if (token !== request) return;
    current = run;
    previous = prior;
    const old = new Map(before?.results.map(r => [r.package, r]));
    rows = data.results;
    for (const row of rows) {
      const last = old.get(row.package);
      if (last?.sha256 !== row.sha256 || row.scenario !== last.scenario ||
          Object.keys(row.checks).join() !== Object.keys(last.checks).join()) continue;
      if (last.status === '通过' && row.status === '失败') row.change = '新增失败';
      if (last.status === '失败' && row.status === '通过') row.change = '已修复';
    }
    rows.sort((a, b) => Number(a.status === '通过') - Number(b.status === '通过'));
    overview();
    switchList(false);
    byId('notice').textContent = !index.runs.some(r => r.tag === index.version)
      ? index.version + ' 尚无报告，以下为历史结果。' : '';
    byId('dashboard').hidden = false;
  } catch {
    if (token === request) failure();
  }
}

picker.onchange = selectRun;
byId('catalog').onclick = () => switchList(true);
byId('results').onclick = () => switchList(false);
filter.onchange = byId('query').oninput = () => { page = 0; list(); };
for (const [id, delta] of [['prev', -1], ['next', 1]]) {
  byId(id).onclick = () => { page += delta; list(); byId('query').focus(); };
}
try {
  index = await read('index.json');
  names = Object.fromEntries(index.samples.map(r => [r.package, r.name]));
  picker.replaceChildren(...index.runs.map(r => new Option(r.tag + (r.trial ? ' · 单款试跑' : ' · 全量回归'), r.id)));
  picker.disabled = index.runs.length === 1;
  await selectRun();
} catch { failure(); }
