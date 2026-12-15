"""发布后回归。分片只上传白名单字段，汇总从固定清单重建每一行。"""
import html
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

MANIFEST = Path(__file__).with_name("samples.json")
VARIANTS = ("original", "baseline", "protected")
SCENARIOS = {
    "com.darkempire78.opencalculator": "2+3=5",
    "org.fossify.math": "2+3=5",
    "net.gsantner.markor": "引导页已切换",
    "org.fossify.notes": "搜索框输入已确认",
}
PASS = "通过"
MISSING = "未完成"
BUILD = {PASS, "下载", "原包验证", "重签", "加固", "产物验证"}
STEPS = {PASS, "校验", "安装", "查找入口", "首启", "界面检查", "运算", "引导翻页",
         "笔记搜索", "回前台", "二次冷启", "场景断言"}
SHA = re.compile("[0-9a-f]{64}")
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")


def samples(count):
    plan = json.loads(MANIFEST.read_text())
    apps = plan["apps"]
    if count not in (1, 1000) or len(apps) != 1000 or len({r["package"] for r in apps}) != 1000:
        raise ValueError("清单数量或包名重复")
    for r in apps:
        f = r["file"]
        if not (re.fullmatch(r"[A-Za-z]\w*(?:\.[A-Za-z]\w*)+", r["package"], re.ASCII)
                and type(r["version"]) is int and r["version"] > 0
                and re.fullmatch(r"/[A-Za-z0-9_.+-]+\.apk", f["name"])
                and 0 < f["size"] <= 50 << 20 and SHA.fullmatch(f["sha256"])
                and r["signers"] and all(SHA.fullmatch(s) for s in r["signers"])):
            raise ValueError("无效的应用元数据")
    return apps[:count]


def shards(apps):
    # 交错分片，避免大包集中到最后一台机器。旧系统独立复测首批固定样本。
    n = (len(apps) + 24) // 25
    return {**{f"35-{i}": apps[i::n] for i in range(n)}, "28-0": apps[:5]}


def identity():
    return dict(tag=os.environ["TAG"], commit=os.environ["COMMIT"],
                archive_sha256=os.environ["ARCHIVE_SHA"], count=int(os.environ["COUNT"]))


def run_shard(info, name, apps):
    import build
    import device
    from catalog import DATA, save

    if build.run(build.CLI, "--version").strip() != "shield " + info["tag"][1:]:
        raise ValueError("CLI 版本与发布标签不一致")
    os.umask(0o077)
    build.key()
    records = {}
    results = []

    def checkpoint():
        save(Path(os.environ["PART"]), dict(info=info, shard=name, records=records))

    for app in apps:
        pkg = app["package"]
        result = {"app": app}
        try:
            build.build(app, DATA / pkg, result)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile):
            status = result["stage"]
        else:
            status = PASS
            results.append(result)
        records[pkg] = dict(sha256=app["file"]["sha256"], build=status)
        checkpoint()
        print(pkg, status, flush=True)

    for pkg, variant, case in device.smoke(results, int(name.split("-")[0])):
        status = case["step"]
        if status == PASS and pkg in SCENARIOS and case.get("business") != SCENARIOS[pkg]:
            status = "场景断言"
        records[pkg][variant] = status
        checkpoint()


def read_part(path, info, name, apps):
    try:
        if path.stat().st_size > 65536:
            raise ValueError()
        part = json.loads(path.read_text())
        if part["info"] != info or part["shard"] != name:
            raise ValueError()
        known = {r["package"]: r["file"]["sha256"] for r in apps}
        records = part["records"]
        if not isinstance(records, dict):
            raise ValueError()
        for pkg, rec in records.items():
            if (rec["sha256"] != known[pkg] or rec["build"] not in BUILD
                    or set(rec) - {"sha256", "build", *VARIANTS}
                    or any(rec[v] not in STEPS for v in VARIANTS if v in rec)):
                raise ValueError()
        return records
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print(name, "分片缺失或校验失败")
        return {}


def summarize(info, apps, folder, healthy=True):
    checks = {r["package"]: {} for r in apps}
    for name, group in shards(apps).items():
        records = read_part(folder / f"{name}.json", info, name, group)
        for r in group:
            pkg = r["package"]
            rec = records.get(pkg, {})
            build = rec.get("build", MISSING)
            steps = {v: rec.get(v, MISSING) if build == PASS else "未执行" for v in VARIANTS}
            checks[pkg][name.split("-")[0]] = dict(build=build, **steps)
    rows = []
    for r in apps:
        pkg = r["package"]
        values = [s for record in checks[pkg].values() for s in record.values()]
        status = MISSING if MISSING in values else PASS if all(s == PASS for s in values) else "失败"
        rows.append(dict(package=pkg, versionCode=r["version"], sha256=r["file"]["sha256"],
                         scenario=SCENARIOS.get(pkg, "仅通用检查"), checks=checks[pkg], status=status))
    totals = {s: sum(row["status"] == s for row in rows) for s in (PASS, "失败", MISSING)}
    return dict(**info, infrastructure_ok=healthy, totals=totals, results=rows,
                all_passed=healthy and totals[PASS] == len(apps) == info["count"])


def render(report, folder):
    folder.mkdir(parents=True, exist_ok=True)
    tag = report["tag"]
    outcome = "全部通过" if report["all_passed"] else "未全部通过"
    title = f"Shellsmith {tag} · {report['count']} 款应用 · {outcome}"
    summary = "　".join(f"{status} {n}" for status, n in report["totals"].items())
    if not report["infrastructure_ok"]:
        summary += "　工作流异常，请检查分片及发布包"
    meta = f"发布提交 {report['commit']}　Linux CLI 包 SHA-256 {report['archive_sha256'] or '不可用'}"
    body = []
    for row in sorted(report["results"], key=lambda r: r["status"] == PASS):
        for api, rec in row["checks"].items():
            fields = [row["status"], row["package"], row["versionCode"], api, rec["build"],
                      *(rec[v] for v in VARIANTS), row["scenario"]]
            cells = "".join(f"<td>{html.escape(str(x))}</td>" for x in fields)
            body.append(f'<tr class="{"pass" if row["status"] == PASS else "fail"}">{cells}</tr>')
    page = f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><style>
body{{font:16px/1.6 system-ui;margin:3vw;color:#18283a}}table{{border-collapse:collapse;width:100%}}
th,td{{text-align:left;padding:8px;border-bottom:1px solid #dde5ec;white-space:nowrap}}
th{{position:sticky;top:0;background:#17314b;color:white}}.fail{{background:#fff1ee}}
.fail td:first-child{{color:#a72217}}.pass td:first-child{{color:#096645}}
small{{overflow-wrap:anywhere}}input:checked~table .pass{{display:none}}
</style><h1>{title}</h1><h2>{summary}</h2><small>{meta}</small>
<p>按包名计数，所有计划系统和对照组都通过才算通过。表中列出失败所在步骤。场景列为计划用例。</p>
<p>每组检查安装、首启、可见界面、指定场景、回前台和二次冷启。原包或仅重签失败时，不能直接判定加固引入了问题。</p>
<input id="filter" type="checkbox"><label for="filter">只看失败和未完成</label>
<table><thead><tr><th>应用结论<th>包名<th>versionCode<th>API<th>构建<th>原包<th>仅重签<th>加固包<th>场景
</thead><tbody>{''.join(body)}</tbody></table></html>"""
    (folder / f"Shellsmith-lab-{tag}.html").write_text(page)
    (folder / f"Shellsmith-lab-{tag}.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        print(f"## {title}\n\n{summary}\n\n{meta}\n\n详见本次运行的 HTML 和 JSON 报告。", file=f)


if __name__ == "__main__":
    if sys.argv[1] == "plan":
        if not TAG.fullmatch(os.environ["TAG"]):
            raise ValueError("无效版本标签")
        print(json.dumps(list(shards(samples(int(os.environ["COUNT"]))))))
    else:
        info = identity()
        apps = samples(info["count"])
        if not TAG.fullmatch(info["tag"]) or not re.fullmatch("[a-f0-9]{40}", info["commit"]):
            raise ValueError("版本或提交异常")
        if sys.argv[1] == "run":
            name = sys.argv[2]
            run_shard(info, name, shards(apps)[name])
        elif sys.argv[1] == "report":
            report = summarize(info, apps, Path("parts"), os.environ["HEALTHY"] == "true")
            render(report, Path("public-report"))
            with open(os.environ["GITHUB_OUTPUT"], "a") as f:
                print(f"passed={str(report['all_passed']).lower()}", file=f)
        else:
            raise ValueError("未知操作")
