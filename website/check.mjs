import assert from 'node:assert/strict';
import { readFile, readdir, access } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { base, output, rewriteLink, renderDocument, groups } from './build.mjs';

const sample = renderDocument('# 示例\n\n## 同名标题\n\n## 同名标题\n\n[跨文档](../usage.md#cli-用法)\n\n<script>alert(1)</script>\n\n| 列 | 值 |\n|---|---|\n| 示例 | 通过 |\n\n~~~html\n<script>这里只是代码</script>\n~~~', 'docs/design/example.md');
assert.deepEqual(sample.headings.map(({ id }) => id), ['示例', '同名标题', '同名标题-1']);
assert.match(sample.html, /href="\/Shellsmith\/docs\/usage\/#cli/);
assert.match(sample.html, /<table>/);
assert.match(sample.html, /&lt;script&gt;这里只是代码&lt;\/script&gt;/);
assert.doesNotMatch(sample.html, /<script>/);
assert.equal(rewriteLink('#配置', 'docs/usage.md'), '#配置');
assert.equal(rewriteLink('../README.md', 'docs/usage.md'), base);
assert.equal(rewriteLink('https://example.com/help', 'docs/usage.md'), 'https://example.com/help');
assert.equal(rewriteLink('javascript:alert(1)', 'docs/usage.md'), undefined);
assert.equal(rewriteLink('file:///private/key', 'docs/usage.md'), undefined);
assert.match(rewriteLink('../../scripts/build-stub.sh', 'docs/ops/build.md'), /^https:\/\/github.com\/android-xiao-jun\/Shellsmith\/blob\/main\/scripts\/build-stub.sh$/);

async function filesIn(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const files = await Promise.all(entries.map((entry) => entry.isDirectory() ? filesIn(path.join(directory, entry.name)) : [path.join(directory, entry.name)]));
  return files.flat();
}
const docsRoot = fileURLToPath(new URL('../docs/', import.meta.url));
const sources = await filesIn(docsRoot);
const documented = new Set(groups.flatMap(([, entries]) => entries.map(([source]) => source)));
for (const source of sources.filter((file) => file.endsWith('.md'))) {
  const relative = 'docs/' + path.relative(docsRoot, source).split(path.sep).join('/');
  assert.ok(documented.has(relative), '新增文档需要进入站点导航：' + relative);
}
const pages = (await filesIn(output)).filter((file) => file.endsWith('.html'));
const html = new Map(await Promise.all(pages.map(async (file) => [file, await readFile(file, 'utf8')])));
const ids = new Map([...html].map(([file, text]) => [file, new Set([...text.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]))]));
let links = 0;
const decode = (value) => value.replaceAll('&amp;', '&').replaceAll('&#x27;', "'").replaceAll('&#39;', "'");
for (const [file, text] of html) {
  assert.match(text, /<html lang="zh-CN">/);
  assert.doesNotMatch(text, /\{\{[A-Z_]+\}\}/);
  assert.equal([...text.matchAll(/<main\b/g)].length, 1, '页面只应有一个 main：' + file);
  const origin = 'https://android-xiao-jun.github.io';
  const sourceUrl = origin + base + path.relative(output, file).split(path.sep).join('/').replace(/index\.html$/, '');
  for (const match of text.matchAll(/<(?:a|link|script|img)\b[^>]*?\b(?:href|src)="([^"]+)"/g)) {
    const url = new URL(decode(match[1]), sourceUrl);
    if (url.origin !== origin) continue;
    assert.ok(url.pathname.startsWith(base), '本地链接漏了项目路径：' + match[1]);
    let target = path.join(output, decodeURIComponent(url.pathname.slice(base.length)));
    if (url.pathname.endsWith('/') || !path.extname(target)) target = path.join(target, 'index.html');
    await access(target).catch(() => assert.fail('链接目标不存在：' + match[1] + '，来源：' + file));
    if (url.hash && ids.has(target)) {
      assert.ok(ids.get(target).has(decodeURIComponent(url.hash.slice(1))), '锚点不存在：' + match[1] + '，来源：' + file);
    }
    links++;
  }
}
const search = JSON.parse(await readFile(path.join(output, 'search.json'), 'utf8'));
assert.ok(search.length > 100);
for (const entry of search) {
  const url = new URL(entry.url, 'https://android-xiao-jun.github.io');
  const target = path.join(output, url.pathname.slice(base.length), 'index.html');
  assert.ok(ids.get(target)?.has(decodeURIComponent(url.hash.slice(1))), '搜索结果必须定位到现有段落：' + entry.url);
}
console.log('网站检查通过：Markdown 渲染、危险 HTML、重复标题、全部文档导航、' + pages.length + ' 个页面、' + links + ' 个站内链接与 ' + search.length + ' 个搜索段落。');
