#!/usr/bin/env python3
"""从带业务前缀的 PVM2 报告生成必保清单和覆盖审计。"""
import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

NON_EXECUTABLE = {'compiler_generated_bridge', 'initializer', 'no_code'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--tsv', type=Path)
    parser.add_argument('--markdown', type=Path)
    args = parser.parse_args()
    report = json.loads(args.report.read_text())
    rows = []
    for method in report['methods']:
        descriptor = method['descriptor']
        cls, rest = descriptor.split('->', 1)
        name = rest.split('(', 1)[0]
        verified = bool(method.get('artifact_verified'))
        kind = 'verified' if verified else (method.get('reason') or 'skipped')
        top_level = '$' not in cls and not name.startswith('<')
        rows.append({'descriptor': descriptor, 'class': cls, 'name': name,
                     'verified': verified, 'kind': kind, 'top_level': top_level})
    selected = sorted(r['descriptor'] for r in rows if r['verified'] and r['top_level'])
    if args.tsv:
        args.tsv.write_text(''.join(f'base\t{value}\n' for value in selected))
    counts = Counter(r['kind'] for r in rows)
    executable = [r for r in rows if r['kind'] not in NON_EXECUTABLE]
    executable_verified = sum(1 for r in executable if r['verified'])
    top = [r for r in rows if r['top_level']]
    top_executable = [r for r in top if r['kind'] not in NON_EXECUTABLE]
    top_verified = sum(1 for r in top_executable if r['verified'])
    skipped_by_class = defaultdict(int)
    for r in executable:
        if not r['verified']:
            skipped_by_class[r['class']] += 1
    lines = [
        '# 业务方法覆盖审计', '',
        f'- 报告：`{args.report}`',
        f'- 前缀候选总数：{len(rows)}',
        f'- 可执行业务候选（排除编译器桥、初始化器、无代码）：{len(executable)}',
        f'- 可执行业务候选产物核验通过：{executable_verified}/{len(executable)} '
        f'({executable_verified / len(executable) * 100:.1f}%)',
        f'- 顶层类业务候选：{len(top_executable)}；产物核验通过：{top_verified}/'
        f'{len(top_executable)} ({top_verified / len(top_executable) * 100:.1f}%)',
        f'- 生成顶层类必保清单：{len(selected)}',
        '', '| 分类 | 数量 |', '| --- | ---: |',
    ]
    for kind, value in counts.most_common():
        lines.append(f'| `{kind}` | {value} |')
    lines += ['', '| 未转换业务类（前 20） | 数量 |', '| --- | ---: |']
    for cls, value in sorted(skipped_by_class.items(), key=lambda item: (-item[1], item[0]))[:20]:
        lines.append(f'| `{cls}` | {value} |')
    lines += ['', '说明：未转换方法仍位于加密 DEXB 载荷中并按原 DEX 执行，但未进入 PVM2 虚拟机；'
              '编译器桥接、初始化器和无代码方法不计入可执行业务方法。顶层类指标排除内部类、'
              'lambda、Kotlin 合成类和构造器，作为必保清单的保守口径。', '']
    if args.markdown:
        args.markdown.write_text('\n'.join(lines))
    print(json.dumps({'total': len(rows), 'executable': len(executable),
                      'verified': executable_verified, 'top_executable': len(top_executable),
                      'top_verified': top_verified, 'required': len(selected),
                      'counts': counts}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
