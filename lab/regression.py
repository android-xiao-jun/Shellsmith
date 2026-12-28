"""发布后回归。分片只上传白名单字段，汇总从固定清单重建每一行。"""
import html
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import statistics
from collections import Counter
import zipfile

MANIFEST = Path(__file__).with_name("samples.json")
VARIANTS = ("original", "baseline", "protected")
TIMINGS = {"first_ms": "首启 ms", "hot_ms": "热启 ms", "cold_ms": "二次冷启 ms", "pss_kb": "PSS KiB"}
CASE_METRICS = (*TIMINGS, "list_changed", "graphics_retry")
MEASUREMENTS = {"protect_ms", "sign_verify_ms", "output_bytes"} | {
    f"{v}_{metric}" for v in VARIANTS for metric in CASE_METRICS
}
SCENARIOS = {
    "com.darkempire78.opencalculator": "2+3=5",
    "org.fossify.math": "2+3=5",
    "net.gsantner.markor": "引导页已切换",
    "org.fossify.notes": "搜索框输入已确认",
}
PASS = "通过"
MISSING = "未完成"
BUILD = {PASS, "下载", "原包验证", "重签", "加固", "产物验证"}
STEPS = {PASS, MISSING, "校验", "安装", "查找入口", "首启", "界面检查", "运算", "引导翻页",
         "笔记搜索", "列表翻页", "回前台", "二次冷启", "场景断言"}
REASONS = {"模拟器退出", "界面树不可读", "界面树缺少可验证内容", "未解析桌面入口", "旧版应用警告",
           "系统权限请求", "系统设置", "文件选择器", "目标窗口未获焦点", "主进程不可见",
           "启动等待超时", "启动入口不存在", "启动权限被拒绝", "启动命令未成功", "Java 崩溃", "Native 崩溃", "AndroidX 初始化类型错误",
           "旧进程或窗口未退出", "依赖注入初始化失败", "数据库表缺失", "类加载失败", "原生库加载失败",
           "检查异常", "命令超时", "命令失败", "不支持的架构", "无 DEX", "清单命名空间",
           "清单整数格式", "清单自定义属性", "清单重打包", "构建工具缺失", "数据库模型索引", "构建命令失败"}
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


def valid_tag(tag, sha):
    return bool(TAG.fullmatch(tag) or (re.fullmatch("[a-f0-9]{40}", sha) and tag == "source-" + sha))


def run_shard(info, name, apps):
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("仅允许在 GitHub 托管运行器上执行应用回归")
    import build
    import device
    from catalog import DATA, save

    if info is not None and not info["tag"].startswith("source-") and build.run(build.CLI, "--version").strip() != "shield " + info["tag"][1:]:
        raise ValueError("CLI 版本与发布标签不一致")
    os.umask(0o077)
    build.key()
    records = {}
    results = []

    def checkpoint():
        if info is not None:
            save(Path(os.environ["PART"]), dict(info=info, shard=name, records=records))

    for app in apps:
        pkg = app["package"]
        result = {"app": app}
        reasons = {}
        try:
            build.build(app, DATA / pkg, result)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
            if isinstance(exc, build.BuildError):
                reasons["build"] = str(exc)
            status = result["stage"]
        else:
            status = PASS
            results.append(result)
        performance = {k: result[k] for k in ("protect_ms", "sign_verify_ms") if k in result}
        if status == PASS:
            performance["output_bytes"] = result["size"]
        records[pkg] = dict(sha256=app["file"]["sha256"], build=status, reasons=reasons, performance=performance)
        checkpoint()
        print(pkg, status, flush=True)

    for pkg, variant, case in device.smoke(results, int(name.split("-")[0])):
        status = case["step"]
        if status == PASS and pkg in SCENARIOS and case.get("business") != SCENARIOS[pkg]:
            status = "场景断言"
        records[pkg][variant] = status
        for metric in CASE_METRICS:
            if metric in case:
                records[pkg]["performance"][f"{variant}_{metric}"] = case[metric]
        if case.get("reason"):
            records[pkg]["reasons"][variant] = case["reason"]
        checkpoint()
    return records


# 固定包名，清单变动或样本缺失时必须显式更新。
COMPAT = (
    "com.martinmimigames.simplefileexplorer", "com.martinmimigames.tinymusicplayer",
    "com.martinmimigames.littlemusicplayer", "nodomain.playmaker", "nodomain.hoopdraw",
    "com.dede.android_eggs", "org.bandev.buddhaquotes", "subins2000.manglish",
    "simbio.se.nheengare", "opencontacts.open.com.opencontacts", "nz.eloque.foss_wallet",
    "me.ash.reader", "ch.digitale_gesellschaft.winterkongress.schedule",
    "io.github.evokelektrique.tunnelforge", "com.github.ashutoshgngwr.tenbitclockwidget", "com.noirgym.app",
)


# 仅用于源码回归。原包在离线 API 35 上已复现，正式版报告仍按失败记。
CONTROL_FAILURES = {
    "com.martinmimigames.simplefileexplorer": ("首启", "Java 崩溃"),
    "com.martinmimigames.tinymusicplayer": ("首启", "系统设置"),
}


def source_verdict(pkg, row):
    if row.get("build") != PASS:
        return "失败"
    if all(row.get(key) == PASS for key in VARIANTS):
        return PASS
    expected = CONTROL_FAILURES.get(pkg)
    if expected and all((row.get(key), row.get("reasons", {}).get(key)) == expected for key in VARIANTS):
        return "与原包一致（运行失败）"
    return "失败"


def diagnostic_text(reasons, perf):
    labels = {"build": "构建", "original": "原包", "baseline": "仅重签", "protected": "加固包"}
    items = [labels[k] + " " + v for k, v in reasons.items() if k in labels and v in REASONS]
    if any(perf.get(v + "_graphics_retry") for v in VARIANTS):
        items.append("图形环境重试")
    return "、".join(items)


def source_samples(selection):
    apps = {app["package"]: app for app in samples(1000)}
    names = [s.strip() for s in selection.split(",")] if selection else COMPAT
    if len(names) > 16 or len(set(names)) != len(names) or any(name not in apps for name in names):
        raise ValueError("请选择固定清单内的 1 至 16 个不同包名，使用英文逗号分隔")
    return [apps[name] for name in names]


def source_compat():
    selection = os.getenv("LAB_PACKAGES", "")
    chosen = source_samples(selection)
    records = run_shard(None, "35-source", chosen)
    ok = True
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        from device import graphics_backend
        print("## 源码定向回归 · API 35 ·", os.environ["GITHUB_SHA"], file=out)
        print("指定包名复测" if selection else "固定定向名单", len(chosen), "款。", file=out)
        print("首选软件渲染后端", graphics_backend(35), "，切换后端的样本不用于性能对比。", file=out)
        print("|包名|构建|原包|仅重签|加固包|诊断|定向结论|加固 ms|首启 ms（原包 / 重签 / 加固）|热启 ms|二次冷启 ms|PSS KiB|\n|---|---|---|---|---|---|---|---|---|---|---|---|", file=out)
        for app in chosen:
            pkg = app["package"]
            row = records.get(pkg, {})
            steps = [row.get(key, MISSING) for key in ("build", *VARIANTS)]
            verdict = source_verdict(pkg, row)
            ok &= verdict != "失败"
            perf = row.get("performance", {})
            reasons = diagnostic_text(row.get("reasons", {}), perf)
            timings = [" / ".join(str(perf.get(f"{v}_{key}", "—")) for v in VARIANTS)
                       for key in TIMINGS]
            print("", pkg, *steps, reasons, verdict, perf.get("protect_ms", "—"), *timings, "", sep="|", file=out)
    if not ok:
        raise SystemExit("定向样本存在失败或缺项")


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
            performance = rec.get("performance", {})
            if (not isinstance(performance, dict) or set(performance) - MEASUREMENTS
                    or any(type(v) is not int or not 0 <= v <= 2**34 for v in performance.values())
                    or any(v > 1 for k, v in performance.items() if k.endswith(("_list_changed", "_graphics_retry")))):
                raise ValueError()
            reasons = rec.get("reasons", {})
            if (not isinstance(reasons, dict) or set(reasons) - {"build", *VARIANTS}
                    or any(v not in REASONS or k not in rec or rec[k] == PASS for k, v in reasons.items())
                    or rec["sha256"] != known[pkg] or rec["build"] not in BUILD
                    or set(rec) - {"sha256", "build", "reasons", "performance", *VARIANTS}
                    or any(rec[v] not in STEPS for v in VARIANTS if v in rec)):
                raise ValueError()
        return records
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        print(name, "分片缺失或校验失败")
        return {}


def classify(check):
    if MISSING in check.values():
        return MISSING
    if check["build"] != PASS:
        return "构建阶段"
    if check["original"] != PASS:
        return "原包未通过"
    if check["baseline"] != PASS:
        return "仅重签未通过"
    return PASS if check["protected"] == PASS else "加固后独有失败"


def performance_summary(rows):
    # 只对同一应用、同一系统、三组都通过的成对样本做差，不将缺测填零。
    summary = {}
    for api in ("35", "28"):
        eligible = [r["performance"][api] for r in rows if r.get("category", {}).get(api) == PASS]
        paired = [p for p in eligible if not any(p.get(v + "_graphics_retry") for v in VARIANTS)]
        stats = {"graphics_excluded": len(eligible) - len(paired)}
        # 保留原先的重签对照字段。不同基线独立配对，缺测和重试不影响其他应用。
        for key in TIMINGS:
            for variant in ("baseline", "original"):
                a, b = variant + "_" + key, "protected_" + key
                pairs = [(p[a], p[b]) for p in paired if p.get(a, 0) > 0 and p.get(b, 0) > 0]
                deltas = sorted(y - x for x, y in pairs)
                field = key if variant == "baseline" else "vs_original_" + key
                stats[field] = {"pairs": len(deltas), "missing": len(paired) - len(deltas)}
                if deltas:
                    stats[field].update(median=statistics.median(deltas), p95=deltas[(95*len(deltas)-1)//100],
                                        median_percent=round(statistics.median((y-x)*100/x for x, y in pairs), 2))
        built = [r["performance"][api] for r in rows if r["checks"].get(api, {}).get("build") == PASS]
        for key in ("protect_ms", "sign_verify_ms"):
            values = sorted(p[key] for p in built if p.get(key, 0) > 0)
            if values:
                stats[key] = dict(count=len(values), median=statistics.median(values),
                                  p95=values[(95*len(values)-1)//100])
        stats["list_checked"] = sum(all(v + "_list_changed" in p for v in VARIANTS) for p in eligible)
        stats["list_changed"] = sum(all(p.get(v + "_list_changed") == 1 for v in VARIANTS) for p in eligible)
        summary[api] = stats
    return summary


def summarize(info, apps, folder, healthy=True):
    checks = {r["package"]: {} for r in apps}
    diagnostics = {pkg: {} for pkg in checks}
    measurements = {pkg: {} for pkg in checks}
    for name, group in shards(apps).items():
        records = read_part(folder / f"{name}.json", info, name, group)
        for r in group:
            pkg = r["package"]
            rec = records.get(pkg, {})
            build = rec.get("build", MISSING)
            steps = {v: rec.get(v, MISSING) if build == PASS else "未执行" for v in VARIANTS}
            api = name.split("-")[0]
            checks[pkg][api] = dict(build=build, **steps)
            measurements[pkg][api] = rec.get("performance", {})
            if rec.get("reasons"):
                diagnostics[pkg][api] = rec["reasons"]
    rows = []
    for r in apps:
        pkg = r["package"]
        values = [s for record in checks[pkg].values() for s in record.values()]
        status = MISSING if MISSING in values else PASS if all(s == PASS for s in values) else "失败"
        rows.append(dict(package=pkg, versionCode=r["version"], sha256=r["file"]["sha256"],
                         scenario=SCENARIOS.get(pkg, "仅通用检查"), checks=checks[pkg], status=status,
                         diagnostics=diagnostics[pkg], performance=measurements[pkg],
                         category={api: classify(rec) for api, rec in checks[pkg].items()}))
    totals = {s: sum(row["status"] == s for row in rows) for s in (PASS, "失败", MISSING)}
    built = sum(c["35"]["build"] == PASS for c in checks.values())
    controls = [c["35"]["protected"] for c in checks.values()
                if c["35"]["original"] == c["35"]["baseline"] == PASS
                and c["35"]["protected"] not in (MISSING, "未执行")]
    healthy = healthy and not totals[MISSING]
    return dict(**info, infrastructure_ok=healthy, totals=totals, results=rows,
                categories=dict(Counter(r["category"]["35"] for r in rows)),
                performance_summary=performance_summary(rows),
                suite="offline-v3", api35=dict(built=built, compared=len(controls), passed=controls.count(PASS)),
                all_passed=healthy and totals[PASS] == len(apps) == info["count"])


def render(report, folder):
    folder.mkdir(parents=True, exist_ok=True)
    tag = report["tag"]
    outcome = "全部通过" if report["all_passed"] else "未全部通过"
    title = f"Shellsmith {tag} · {report['count']} 款应用 · {outcome}"
    summary = "　".join(f"{status} {n}" for status, n in report["totals"].items())
    if not report["infrastructure_ok"]:
        summary += "　工作流异常，请检查分片及发布包"
    metrics = report["api35"]
    summary += (f"　API 35 构建通过 {metrics['built']}/{report['count']}"
                f"　有效对照通过 {metrics['passed']}/{metrics['compared']}")
    meta = f"构建提交 {report['commit']}　Linux CLI 包 SHA-256 {report['archive_sha256'] or '不可用'}"
    summary += "　API 35 分类 · " + "　".join(f"{k} {v}" for k, v in report["categories"].items())
    perf_summary = []
    for api, stats in report["performance_summary"].items():
        for key, label in (("protect_ms", "加固"), ("sign_verify_ms", "产物签名及验签")):
            if key in stats:
                m = stats[key]
                perf_summary.append(f"API {api} {label} · {m['count']} 款，中位数 {m['median']} ms，P95 {m['p95']} ms")
        for key, label in TIMINGS.items():
            for prefix, control in (("", "重签"), ("vs_original_", "原包")):
                m = stats[prefix + key]
                if m["pairs"]:
                    perf_summary.append(f"API {api} {label} · 配对 {m['pairs']}，缺测 {m['missing']}，"
                                        f"加固减{control}中位数 {m['median']}，P95 {m['p95']}，相对中位数 {m['median_percent']}%")
        if stats["graphics_excluded"]:
            perf_summary.append(f"API {api} 图形环境重试 {stats['graphics_excluded']} 款，未计入性能对比")
        if stats["list_checked"]:
            perf_summary.append(f"API {api} 标准列表三组均观测 {stats['list_checked']}，"
                                f"三组界面均变化 {stats['list_changed']}，仅作交互观测")
    highlights = "　".join(perf_summary)
    body = []
    for row in sorted(report["results"], key=lambda r: r["status"] == PASS):
        for api, rec in row["checks"].items():
            reasons = row["diagnostics"].get(api, {})
            perf = row.get("performance", {}).get(api, {})
            detail = diagnostic_text(reasons, perf)
            timings = [" / ".join(str(perf.get(f"{v}_{key}", "—")) for v in VARIANTS)
                       for key in TIMINGS]
            fields = [row["status"], row["category"][api], row["package"], row["versionCode"], api, rec["build"],
                      *(rec[v] for v in VARIANTS), row["scenario"], detail, perf.get("protect_ms", "—"),
                      perf.get("sign_verify_ms", "—"), *timings]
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
<p>{highlights}</p>
<p>按包名计数，所有计划系统和对照组都通过才算通过。表中列出失败所在步骤。场景列为计划用例。有效对照仅统计 API 35 原包和仅重签均通过且有加固运行结果的应用。</p>
<p>每组检查安装、首启、可见界面、指定场景、回前台和二次冷启。原包或仅重签失败时，不能直接判定加固引入了问题。</p>
<p>启动和主进程 PSS 按原包、仅重签、加固包排列。热启只统计系统确认的 HOT，PSS 取二次冷启后的单次读数。破折号表示未采集，耗时不计入通过条件。</p>
<input id="filter" type="checkbox"><label for="filter">只看失败和未完成</label>
<table><thead><tr><th>应用结论<th>分组诊断<th>包名<th>versionCode<th>API<th>构建<th>原包<th>仅重签<th>加固包<th>场景<th>诊断<th>加固 ms<th>签名及验签 ms<th>首启 ms<th>热启 ms<th>二次冷启 ms<th>PSS KiB
</thead><tbody>{''.join(body)}</tbody></table></html>"""
    (folder / f"Shellsmith-lab-{tag}.html").write_text(page)
    (folder / f"Shellsmith-lab-{tag}.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        print(f"## {title}\n\n{summary}\n\n{highlights}\n\n{meta}\n\n详见本次运行的 HTML 和 JSON 报告。", file=f)


if __name__ == "__main__":
    if sys.argv[1] == "source":
        source_compat()
    elif sys.argv[1] == "check-source":
        source_samples(os.environ["LAB_PACKAGES"])
    elif sys.argv[1] == "plan":
        if not valid_tag(os.environ["TAG"], os.getenv("GITHUB_SHA", "")):
            raise ValueError("无效版本标签")
        print(json.dumps(list(shards(samples(int(os.environ["COUNT"]))))))
    else:
        info = identity()
        apps = samples(info["count"])
        if (not valid_tag(info["tag"], info["commit"]) or not re.fullmatch("[a-f0-9]{40}", info["commit"])
                or (info["tag"].startswith("source-") and (info["commit"] != os.environ["GITHUB_SHA"]
                    or not SHA.fullmatch(info["archive_sha256"])))):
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
