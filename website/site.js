const base = document.body.dataset.base;
const themeButton = document.querySelector('.theme-toggle');
let storedTheme;
try { storedTheme = localStorage.getItem('shellsmith-site-theme'); } catch { /* 存储被禁用时仍可切换当前页面。 */ }
let theme = ['light', 'dark'].includes(storedTheme) ? storedTheme : (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
function applyTheme() {
  document.documentElement.dataset.theme = theme;
  themeButton.setAttribute('aria-label', '切换到' + (theme === 'dark' ? '浅色' : '深色') + '主题');
  document.querySelector('meta[name="theme-color"]').content = theme === 'dark' ? '#101c2b' : '#f6f9fb';
}
applyTheme();
themeButton.addEventListener('click', () => {
  theme = theme === 'dark' ? 'light' : 'dark';
  applyTheme();
  try { localStorage.setItem('shellsmith-site-theme', theme); } catch { /* 当前页面的主题已生效。 */ }
});

const dialog = document.querySelector('.search-dialog');
const input = document.querySelector('#doc-search');
const status = document.querySelector('.search-status');
const results = document.querySelector('.search-results');
let indexPromise;
const getIndex = () => {
  if (!indexPromise) {
    indexPromise = fetch(base + 'search.json').then((response) => {
      if (!response.ok) throw new Error('索引不可用');
      return response.json();
    }).catch((error) => { indexPromise = null; throw error; });
  }
  return indexPromise;
};

async function search() {
  const query = input.value.trim().slice(0, 120).toLocaleLowerCase();
  results.replaceChildren();
  if (!query) { status.textContent = '输入关键词，搜索全部文档。'; return; }
  status.textContent = '正在搜索…';
  try {
    const index = await getIndex();
    if (query !== input.value.trim().slice(0, 120).toLocaleLowerCase()) return;
    const terms = query.split(/\s+/);
    // ponytail: 当前只有十余份文档，按段落直接检索；索引超过数 MiB 时再换专用搜索引擎。
    const matches = index.map((entry) => {
      const title = entry.title.toLocaleLowerCase();
      const heading = entry.heading.toLocaleLowerCase();
      const text = entry.text.toLocaleLowerCase();
      const all = title + ' ' + heading + ' ' + text;
      const score = terms.every((term) => all.includes(term))
        ? terms.reduce((sum, term) => sum + (title.includes(term) ? 8 : 0) + (heading.includes(term) ? 6 : 0) + (text.includes(term) ? 1 : 0), 0)
        : 0;
      return { entry, score };
    }).filter(({ score }) => score > 0).sort((a, b) => b.score - a.score);
    status.textContent = matches.length ? '找到 ' + matches.length + ' 个段落' + (matches.length > 16 ? '，显示最相关的 16 项。' : '。') : '没有找到匹配内容。试试“签名”“BYOS”或“iOS”。';
    for (const { entry } of matches.slice(0, 16)) {
      if (!entry.url.startsWith(base)) continue;
      const link = document.createElement('a');
      link.href = entry.url;
      const category = document.createElement('span');
      category.textContent = entry.title;
      const heading = document.createElement('strong');
      heading.textContent = entry.heading;
      const preview = document.createElement('p');
      const plain = entry.text.replace(/\s+/g, ' ');
      const first = Math.max(0, plain.toLocaleLowerCase().indexOf(terms[0]) - 24);
      preview.textContent = (first ? '…' : '') + plain.slice(first, first + 135) + (plain.length > first + 135 ? '…' : '');
      link.append(category, heading, preview);
      link.addEventListener('click', () => dialog.close());
      results.append(link);
    }
  } catch {
    status.textContent = '搜索索引加载失败，请重新输入重试，或从文档目录浏览。';
  }
}
const openSearch = () => { if (!dialog.open) dialog.showModal(); input.focus(); search(); };
for (const button of document.querySelectorAll('[data-search-open]')) button.addEventListener('click', openSearch);
document.querySelector('.search-close').addEventListener('click', () => dialog.close());
dialog.addEventListener('click', (event) => { if (event.target === dialog && (event.offsetX < 0 || event.offsetY < 0 || event.offsetX > dialog.clientWidth || event.offsetY > dialog.clientHeight)) dialog.close(); });
input.maxLength = 120;
input.addEventListener('input', search);
document.addEventListener('keydown', (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
    event.preventDefault();
    if (dialog.open) dialog.close(); else openSearch();
  }
});
dialog.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') {
    event.preventDefault();
    dialog.close();
    return;
  }
  const links = [...results.querySelectorAll('a')];
  if (!links.length || !['ArrowDown', 'ArrowUp'].includes(event.key)) return;
  event.preventDefault();
  const current = links.indexOf(document.activeElement);
  const next = current + (event.key === 'ArrowDown' ? 1 : -1);
  if (next < 0) input.focus(); else links[Math.min(next, links.length - 1)].focus();
});

for (const pre of document.querySelectorAll('pre')) {
  const code = pre.querySelector('code');
  if (!code) continue;
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'copy-button';
  button.textContent = '复制';
  button.addEventListener('click', async () => {
    try {
      const text = code.querySelector('.shell-prompt') ? code.textContent.replace(/^\$ /gm, '') : code.textContent;
      await navigator.clipboard.writeText(text);
      button.textContent = '已复制';
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = '请手动复制';
    }
    setTimeout(() => { button.textContent = '复制'; }, 1800);
  });
  pre.append(button);
}
const tabs = [...document.querySelectorAll('[role="tab"]')];
function activateTab(selected) {
  for (const tab of tabs) {
    const active = tab === selected;
    tab.setAttribute('aria-selected', String(active));
    tab.tabIndex = active ? 0 : -1;
    document.getElementById(tab.getAttribute('aria-controls')).hidden = !active;
  }
}
for (const tab of tabs) {
  tab.addEventListener('click', () => activateTab(tab));
  tab.addEventListener('keydown', (event) => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const index = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : (tabs.indexOf(tab) + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
    activateTab(tabs[index]);
    tabs[index].focus();
  });
}
const docNavigation = document.querySelector('.doc-navigation');
if (docNavigation) {
  const mobile = matchMedia('(max-width: 720px)');
  const adaptNavigation = () => { docNavigation.open = !mobile.matches; };
  adaptNavigation();
  mobile.addEventListener('change', adaptNavigation);
}
for (const link of document.querySelectorAll('.mobile-menu a')) link.addEventListener('click', () => { document.querySelector('.mobile-menu').open = false; });

const tocLinks = [...document.querySelectorAll('.docs-toc a')];
if (tocLinks.length && 'IntersectionObserver' in window) {
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) if (entry.isIntersecting) {
      for (const link of tocLinks) {
        if (decodeURIComponent(link.hash.slice(1)) === entry.target.id) link.setAttribute('aria-current', 'location');
        else link.removeAttribute('aria-current');
      }
    }
  }, { rootMargin: '-100px 0px -65% 0px' });
  for (const heading of document.querySelectorAll('.prose h2, .prose h3')) observer.observe(heading);
}
