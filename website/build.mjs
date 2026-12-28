import { readFile, writeFile, mkdir, cp, rm, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
import { buildLab } from './lab-data.mjs';
import { createHash } from 'node:crypto';

const root = fileURLToPath(new URL('../', import.meta.url));
const requireGui = createRequire(path.join(root, 'apps/shield-gui/package.json'));
const { createElement: h } = requireGui('react');
const { renderToStaticMarkup } = requireGui('react-dom/server');
const { default: Markdown } = await import(pathToFileURL(requireGui.resolve('react-markdown')));
const { default: remarkGfm } = await import(pathToFileURL(requireGui.resolve('remark-gfm')));
export const base = '/Shellsmith/';
const repository = 'https://github.com/android-xiao-jun/Shellsmith';
export const output = path.join(root, 'target/website');
const escape = (value) => String(value).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
const textOf = (node) => node.value ?? node.alt ?? (node.children ?? []).map(textOf).join('');
export const slug = (text) => text.toLowerCase().replace(/[^\p{L}\p{N}\p{M}_\-\s]/gu, '').replace(/\s/g, '-');

// ponytail: 文档数量有限，导航在这里明确分组；文档增加时只补路径，不另存一份正文。
export const groups = [
  ['开始使用', [
    ['docs/README.md', '文档概览'], ['docs/usage.md', '使用指南'], ['docs/workspace.md', '工作台与交付验证'], ['docs/mcp.md', 'MCP 接入'],
    ['docs/ops/troubleshooting.md', '常见问题与排障'],
  ]],
  ['保护与授权', [
    ['docs/native-so.md', 'Android SO 加固'],
    ['docs/design/channel-packaging.md', '多渠道打包'],
    ['docs/design/ios-hardening.md', 'iOS 工程接入'], ['docs/design/byos-key-server.md', 'BYOS 密钥服务'],
    ['docs/design/protected-resource-protocol.md', '业务资源保护'],
    ['docs/design/byos-risk-events-v2.md', '风险事件与撤销'],
    ['docs/design/business-authorization-integration.md', '业务登录与授权'],
    ['docs/design/offline-key-provisioning.md', 'USB 受控预置'],
  ]],
  ['原理与开发', [
    ['docs/design/internals.md', '技术内参'], ['docs/design/runtime-security.md', '运行时安全'],
    ['docs/ops/build.md', '源码编译'], ['docs/ops/telemetry.md', '数据与隐私'],
    ['docs/process/test-checklist.md', '测试与兼容性'], ['docs/process/release.md', '发布流程'],
    ['docs/evidence/README.md', '安全证据与边界'],
  ]],
];
const documents = groups.flatMap(([, entries]) => entries);
const routes = new Map(documents.map(([source]) => [
  source, base + source.replace(/\/README\.md$/, '/').replace(/\.md$/, '/'),
]));
routes.set('README.md', base);

export function rewriteLink(href, source) {
  if (!href || href.startsWith('#') || /^(?:https?|mailto):/i.test(href)) return href;
  if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith('/')) return undefined;
  const parsed = new URL(href, 'https://source.invalid/' + source);
  const target = decodeURIComponent(parsed.pathname.slice(1));
  const route = routes.get(target);
  if (route) return route + parsed.search + parsed.hash;
  if (target.startsWith('..')) return repository;
  return repository + (target.endsWith('/') ? '/tree/main/' : '/blob/main/') + target.split('/').map(encodeURIComponent).join('/') + parsed.hash;
}

export function renderDocument(markdown, source) {
  const headings = [];
  const sections = [];
  const ids = new Map();
  let section;
  const collect = () => (tree) => {
    function visit(node) {
      if (node.type === 'heading') {
        const text = textOf(node);
        const plain = slug(text);
        const duplicate = ids.get(plain) ?? 0;
        ids.set(plain, duplicate + 1);
        const id = plain + (duplicate ? '-' + duplicate : '');
        node.data = { ...node.data, hProperties: { ...node.data?.hProperties, id } };
        if (node.depth <= 3) {
          headings.push({ id, text, depth: node.depth });
          section = { heading: text, anchor: id, text: '' };
          sections.push(section);
        }
      } else if (section && node.children && ['paragraph', 'table'].includes(node.type)) {
        section.text += textOf(node) + '\n';
      } else if (section && node.type === 'code') {
        section.text += node.value + '\n';
      }
      for (const child of node.children ?? []) visit(child);
    }
    visit(tree);
  };
  const html = renderToStaticMarkup(h(Markdown, {
    skipHtml: true,
    remarkPlugins: [remarkGfm, collect],
    components: {
      a: ({ href, children }) => h('a', { href: rewriteLink(href, source) }, children),
      img: ({ alt }) => h('span', null, alt),
      table: ({ children }) => h('div', { className: 'table-scroll', tabIndex: 0, 'aria-label': '可横向滚动的表格' }, h('table', null, children)),
    },
  }, markdown));
  return { html, headings, sections, title: headings[0]?.text ?? 'Shellsmith 文档' };
}

export async function build() {
  const response = await fetch('https://api.github.com/repos/android-xiao-jun/Shellsmith/releases/latest', {
    headers: process.env.GITHUB_TOKEN ? { Authorization: 'Bearer ' + process.env.GITHUB_TOKEN } : {},
    signal: AbortSignal.timeout(15000),
  });
  if (!response.ok) throw new Error('无法读取正式发布信息，HTTP ' + response.status);
  const release = await response.json();
  if (!/^v\d+\.\d+\.\d+$/.test(release.tag_name) || !Array.isArray(release.assets)) throw new Error('正式版本元数据无效');
  const version = release.tag_name;
  const download = (suffix) => {
    const asset = release.assets.find((item) => item.name.endsWith(suffix));
    const url = asset?.browser_download_url ?? repository + '/releases/latest';
    if (!url.startsWith(repository + '/releases/')) throw new Error('下载地址不属于正式发布仓库');
    return escape(url);
  };
  const layout = await readFile(path.join(root, 'website/layout.html'), 'utf8');
  const home = await readFile(path.join(root, 'website/index.html'), 'utf8');
  const files = ['site.css', 'site.js', 'lab.css', 'lab.js'];
  const assets = await Promise.all(files.map((file) => readFile(path.join(root, 'website', file))));
  const replacements = {
    LAB_ACTIVE: '', BASE: base, VERSION: escape(version), YEAR: new Date().getUTCFullYear(),
    ASSET_VERSION: createHash('sha256').update(Buffer.concat(assets)).digest('hex').slice(0, 12),
    DOWNLOAD_MAC: download('_macos_universal.dmg'), DOWNLOAD_WINDOWS: download('_windows_x64_setup.exe'),
    DOWNLOAD_LINUX: download('_linux_amd64.AppImage'), DOWNLOAD_DEB: download('_linux_amd64.deb'),
  };
  const fill = (template, values) => template.replace(/\{\{([A-Z_]+)\}\}/g, (_, key) => {
    if (!(key in values)) throw new Error('缺少页面字段：' + key);
    return values[key];
  });
  const page = (content, values) => fill(layout, { ...replacements, ...values, CONTENT: content });
  await rm(output, { recursive: true, force: true });
  await mkdir(path.join(output, 'assets'), { recursive: true });
  for (const file of files) await cp(path.join(root, 'website', file), path.join(output, 'assets', file));
  for (const file of ['product-light.png', 'product-dark.png']) await cp(path.join(root, 'website/assets', file), path.join(output, 'assets', file));
  await cp(path.join(root, 'apps/shield-gui/src-tauri/icons/png/128x128.png'), path.join(output, 'assets/icon.png'));
  await cp(path.join(root, 'apps/shield-gui/src-tauri/icons/png/512x512.png'), path.join(output, 'assets/brand.png'));
  await writeFile(path.join(output, '.nojekyll'), '');
  const pages = [];
  const writePage = async (url, content) => {
    const file = path.join(output, url.slice(base.length), 'index.html');
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, content);
    pages.push(url);
  };
  await writePage(base, page(fill(home, replacements), {
    TITLE: 'Shellsmith · Android 与 iOS 应用加固',
    DESCRIPTION: '在本机完成 Android APK/AAB 的 DEX 与 Native SO 加固、iOS 工程保护、签名和产物验证。支持桌面 GUI、CLI、MCP 及自建 BYOS 密钥服务。',
    CANONICAL: base, BODY_CLASS: 'home-page', DOC_ACTIVE: '',
  }));
  const lab = await readFile(path.join(root, 'website/lab.html'), 'utf8');
  await writePage(base + 'lab/', page(fill(lab, replacements), {
    TITLE: 'Android 兼容性测试 · Shellsmith Lab',
    DESCRIPTION: '按版本查看 F-Droid 应用的加固、安装、启动和离线场景测试结果，比较原包、仅重签和加固包。',
    CANONICAL: base + 'lab/', BODY_CLASS: 'lab-page', DOC_ACTIVE: '', LAB_ACTIVE: 'aria-current="page"',
  }));
  await buildLab(path.join(output, 'lab'), version);
  const search = [{ title: '兼容性测试', heading: 'Shellsmith Lab', text: 'Android 应用回归报告 F-Droid 通过率 失败 加固', url: base + 'lab/#main' }];
  for (const [source, label] of documents) {
    const markdown = await readFile(path.join(root, source), 'utf8');
    const { html, headings, sections, title } = renderDocument(markdown, source);
    const url = routes.get(source);
    const navigation = groups.map(([group, entries]) => '<section><h2>' + escape(group) + '</h2>' +
      entries.map(([entry, name]) => '<a href="' + routes.get(entry) + '"' + (entry === source ? ' aria-current="page"' : '') + '>' + escape(name) + '</a>').join('') + '</section>').join('');
    const toc = headings.filter(({ depth }) => depth === 2 || depth === 3).map(({ id, text, depth }) =>
      '<a class="toc-depth-' + depth + '" href="#' + escape(id) + '">' + escape(text) + '</a>').join('');
    const current = documents.findIndex(([entry]) => entry === source);
    const adjacent = [documents[current - 1], documents[current + 1]].map((entry, i) => entry
      ? '<a href="' + routes.get(entry[0]) + '"><span>' + (i ? '下一篇' : '上一篇') + '</span><strong>' + escape(entry[1]) + '</strong></a>'
      : '<span></span>').join('');
    const content = '<div class="docs-shell"><aside class="docs-sidebar"><details class="doc-navigation" open><summary>文档目录</summary><nav aria-label="文档目录">' + navigation +
      '</nav></details></aside><main id="main" class="docs-main"><div class="doc-breadcrumb"><a href="' + base + '">首页</a><span>/</span><a href="' + base + 'docs/">文档</a><span>/</span>' + escape(label) +
      '</div><article class="prose">' + html + '</article><div class="doc-source"><a href="' + repository + '/edit/main/' + source + '">在 GitHub 编辑此页</a><a href="' + repository + '/issues">反馈文档问题</a></div><nav class="doc-adjacent" aria-label="相邻文档">' +
      adjacent + '</nav></main><aside class="docs-toc"><nav aria-label="本页内容"><h2>本页内容</h2>' + toc + '</nav></aside></div>';
    await writePage(url, page(content, {
      TITLE: escape(label) + ' · Shellsmith',
      DESCRIPTION: escape(title + '。Shellsmith 官方文档，包含配置、操作与安全边界。'),
      CANONICAL: escape(url), BODY_CLASS: 'docs-page', DOC_ACTIVE: 'aria-current="page"',
    }));
    for (const section of sections) {
      search.push({ title: label, heading: section.heading, text: section.text.slice(0, 12000), url: url + '#' + section.anchor });
    }
  }
  await writeFile(path.join(output, 'search.json'), JSON.stringify(search));
  await writeFile(path.join(output, '404.html'), page(
    '<main id="main" class="not-found"><p class="version-note">404</p><h1>这条路径没有找到页面</h1><p>可以返回首页，或搜索文档查找所需内容。</p><a class="button button-primary" href="' + base + '">返回首页</a></main>',
    { TITLE: '页面未找到 · Shellsmith', DESCRIPTION: '返回 Shellsmith 官网或搜索文档。', CANONICAL: base, BODY_CLASS: 'error-page', DOC_ACTIVE: '' },
  ));
  await writeFile(path.join(output, 'sitemap.xml'), '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' +
    pages.map((url) => '<url><loc>https://android-xiao-jun.github.io' + url + '</loc></url>').join('') + '</urlset>');
  await writeFile(path.join(output, 'robots.txt'), 'User-agent: *\nAllow: /\nSitemap: https://android-xiao-jun.github.io/Shellsmith/sitemap.xml\n');
  const size = await stat(path.join(output, 'search.json'));
  console.log('网站生成完成：' + pages.length + ' 个页面，' + search.length + ' 个搜索段落（' + Math.round(size.size / 1024) + ' KiB），输出 target/website');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await build();
