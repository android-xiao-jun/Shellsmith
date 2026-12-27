import { PreflightSummary } from "@/components/app/preflight-summary";
import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { AppButton, SelectInput } from "@/components/app/common";
import { api, onTauriEvent, openDirectoryDialog, openFileDialog, type TaskSnapshot } from "@/lib/tauri";
import { basename, dirname } from "@/lib/path";
import { notifyError } from "@/lib/notify";
import {
  analyze,
  allocate,
  pool,
  scanPackages,
  reportBatch,
  execute,
  prepare,
  recover,
  type Analysis,
  type Workspace,
  type Channel,
  type Job,
} from "@/lib/workspace";
import { ChannelImport, Pager } from "./channel-import";
import { WorkspaceHistory } from "./workspace-history";
import type { Locale } from "@/lib/i18n";

type Choice = { id: string; name: string };
const card = "space-y-4 rounded-2xl border bg-card p-5 shadow-sm";
const line = "flex flex-wrap items-center gap-2";
function Inspection({ info, en }: { info: Analysis; en: boolean }) {
  const a = info.artifact;
  return (
    <div className={card}>
      <strong className="break-all">
        {info.identity || "ELF"} · {a.frameworks.join(", ") || (en ? "No framework signal" : "未发现框架特征")}
      </strong>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {[
          ["DEX", a.dex],
          ["SO", a.libraries.length],
          [en ? "Resources" : "资源项", a.resources],
          [en ? "Signature" : "签名验证", info.signed == null ? "—" : info.signed ? "✓" : "×"],
        ].map(([label, v]) => (
          <div key={label} className="rounded-xl bg-muted/60 p-3 text-xs text-muted-foreground">
            {label}
            <div className="mt-1 text-xl font-semibold text-foreground">{v}</div>
          </div>
        ))}
      </div>
      {info.apk && <PreflightSummary locale={en ? "en" : "zh"} loading={false} report={info.apk} />}
      {info.checks.map((c, i) => (
        <p
          key={i}
          className={
            /blocked|warning/.test(c) ? "break-all text-destructive" : "break-all text-xs text-muted-foreground"
          }
        >
          {c}
        </p>
      ))}
      {Object.entries(a.modules).map(([module, n]) => (
        <p key={module} className="break-all">
          {module} · {n} assets
        </p>
      ))}
      {a.metrics && Object.keys(a.metrics).length > 0 && (
        <div className="grid gap-2 text-xs sm:grid-cols-2">
          {Object.entries(a.metrics).map(([k, v]) => (
            <span key={k}>
              {k} · {Number(v.toFixed(2))}
            </span>
          ))}
        </div>
      )}
      {a.metrics?.selected_methods != null && (
        <p className="text-xs text-muted-foreground">
          {en ? "Verified / selected methods" : "已验证 / 选中方法"} · {a.metrics.verified_methods ?? "—"} /{" "}
          {a.metrics.selected_methods} ·{" "}
          {en ? "Conversion success applies only to attempted methods." : "转换成功率仅针对尝试转换的方法。"}
        </p>
      )}
      {a.skip_reasons && (
        <details className="rounded-lg border p-3 text-xs" open>
          <summary>{en ? "Why methods were skipped" : "跳过原因"}</summary>
          {Object.entries(a.skip_reasons).map(([k, v]) => (
            <p key={k}>
              {k} · {v}
            </p>
          ))}
        </details>
      )}
      {a.sha256 && a.metrics?.method_coverage_percent == null && (
        <p className="text-xs text-muted-foreground">
          {en ? "No method coverage measurement" : "没有可用的方法覆盖率读数"}
        </p>
      )}
      {a.sha256 && <p className="break-all font-mono text-xs text-muted-foreground">SHA-256 · {a.sha256}</p>}
      {a.libraries.length > 0 && (
        <div className="max-h-80 divide-y overflow-auto text-xs">
          <p className="pb-2">
            {en
              ? "16 KB · ZIP applies to uncompressed APK entries only. Verify external dependencies on the target."
              : "16 KB 对齐 · ZIP 仅检查 APK 内未压缩库。待确认依赖需结合设备系统库判断。"}
          </p>
          {a.libraries.map((l, i) => (
            <details key={i} className="break-all py-2">
              <summary className="cursor-pointer">
                {l.abi}{" "}
                {l.abi_mismatch && (
                  <strong className="text-destructive">{en ? "ABI path mismatch" : "架构与目录不符"}</strong>
                )}{" "}
                · {basename(l.name)} · ELF {l.elf_16k ? "✓" : "×"} · ZIP{" "}
                {l.zip_16k == null ? "—" : l.zip_16k ? "✓" : "×"}{" "}
                {l.unresolved.length > 0 && "⚠ " + l.unresolved.length}
              </summary>
              {l.name} · {l.size} B<p>DT_NEEDED · {l.needed.join(", ") || "—"}</p>
              {l.unresolved.length > 0 && (
                <p>
                  {en ? "Check" : "待确认"} · {l.unresolved.join(", ")}
                </p>
              )}
            </details>
          ))}
        </div>
      )}
    </div>
  );
}
export function WorkspacePage({ active, locale }: { active: boolean; locale: Locale }) {
  const en = locale === "en";
  const t = (zh: string, english: string) => (en ? english : zh);
  const [tab, setTab] = useState(0);
  const [limit, setLimit] = useState(2);
  const [effective, setEffective] = useState(0);
  const [page, setPage] = useState(0);
  const [data, render] = useState<Workspace>({ jobs: [], projects: [] });
  const current = useRef(data);
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [importing, setImporting] = useState(false);
  const [running, setRunning] = useState(false);
  const paused = useRef(true);
  const cancel = useRef(new Set<string>());
  const [pausing, setPausing] = useState(false);
  const [certs, setCerts] = useState<Choice[]>([]);
  const [profiles, setProfiles] = useState<Choice[]>([]);
  const [step, setStep] = useState<Record<string, string>>({});
  const [revision, refresh] = useState(0);
  const [info, show] = useState<Analysis | null>(null);
  const [source, setSource] = useState("");
  const [details, setDetails] = useState<Record<string, string>>({});
  const writes = useRef(Promise.resolve());
  const save = (update: (v: Workspace) => Workspace, jobId?: string) => {
    const next = writes.current.then(async () => {
      const data = update(current.current);
      if (jobId) {
        const previous = current.current.jobs.find((j) => j.id === jobId)?.status;
        const status = data.jobs.find((j) => j.id === jobId)?.status;
        if (!status || status === previous) return;
        await invoke("set_job_status", { id: jobId, previous, status });
      } else await invoke("save_workspace", { data });
      current.current = data;
      render(data);
    });
    writes.current = next.catch(() => {
      paused.current = true;
      setReady(false);
    });
    return next;
  };
  useEffect(() => {
    let mounted = true;
    invoke<Workspace>("load_workspace")
      .then((data) => {
        if (!mounted) return;
        current.current = recover(data);
        render(current.current);
        setReady(true);
      })
      .catch((e) => notifyError(String(e)));
    const events = [
      onTauriEvent<TaskSnapshot>("task-state", (s) => {
        if (current.current.jobs.some((j) => j.id === s.task_id))
          setStep((v) => (v[s.task_id] === s.current_step ? v : { ...v, [s.task_id]: s.current_step }));
        if (s.status !== "running") refresh((x) => x + 1);
      }),
      onTauriEvent("history-write-error", () => notifyError("任务记录写入失败")),
    ];
    return () => {
      mounted = false;
      for (const event of events) void event.then((stop) => stop());
    };
  }, []);
  useEffect(() => {
    if (!active) return;
    let mounted = true;
    Promise.all([api.listCertificates(), api.listByosProfiles()])
      .then(([certs, p]) => {
        if (mounted) {
          setCerts(certs.map(({ id, name }) => ({ id, name })));
          setProfiles(p.profiles);
        }
      })
      .catch((e) => notifyError(String(e)));
    return () => {
      mounted = false;
    };
  }, [active]);
  async function action(fn: () => Promise<void>) {
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      notifyError(String(e));
    } finally {
      setBusy(false);
    }
  }
  async function inspect(path: string, dir = false) {
    show(null);
    setSource(path);
    const result = await analyze(path, undefined, dir);
    show(result);
    return result;
  }
  async function submit(projects: Channel[], jobs: Job[], run: boolean) {
    if (jobs.length + current.current.jobs.filter((j) => j.status === "queued").length > 200)
      throw Error(t("等待队列最多 200 项，请先运行已有任务", "Run existing jobs first. Queue limit is 200."));
    await save((v) => {
      // 仅收起整批已完成的成功项，历史和磁盘报告继续保留。
      const pending = new Set(
        v.jobs.filter((j) => ["running", "queued"].includes(j.status)).map((j) => dirname(j.output)),
      );
      const keep = v.jobs.filter((j, i) => i < 200 || j.status !== "succeeded" || pending.has(dirname(j.output)));
      return { projects, jobs: [...jobs, ...keep] };
    });
    setStep({});
    setDetails((v) => Object.fromEntries(current.current.jobs.filter((j) => v[j.id]).map((j) => [j.id, v[j.id]])));
    setPage(0);
    if (run) void start(jobs);
  }
  async function retry(j: Job) {
    const scan = await scanPackages([j.config.input]);
    if (!scan.files.length) throw Error(scan.skipped.join(" · "));
    const config = { ...j.config, directory: j.roots?.length ? j.config.directory : scan.directory };
    const job = await prepare(config, scan.files[0], j.id);
    await submit(current.current.projects, await allocate([job]), true);
  }
  async function finishReports(jobs: Job[]) {
    for (const directory of new Set(jobs.map((j) => dirname(j.output)))) {
      const rows = current.current.jobs.filter((j) => j.roots?.length && dirname(j.output) === directory);
      if (rows.length && rows.every((j) => !["running", "queued"].includes(j.status))) {
        try {
          await reportBatch(rows);
        } catch (e) {
          notifyError(t("批次报告写入失败", "Cannot write report") + " · " + String(e));
        }
      }
    }
  }
  async function start(jobs: Job[]) {
    if (!paused.current || running || !jobs.length) return;
    paused.current = false;
    setRunning(true);
    setPausing(false);
    try {
      const largest = Math.max(...jobs.map((j) => j.bytes));
      const budget = async () => {
        const size = Math.min(jobs.length, limit, await invoke<number>("batch_limit", { largest }));
        setEffective(size);
        return size;
      };
      await pool(
        jobs,
        limit,
        async (job) => {
          let claimed = false;
          await save(
            (v) => ({
              ...v,
              jobs: v.jobs.map((j) => {
                if (j.id !== job.id || j.status !== "queued" || paused.current || cancel.current.has(j.id))
                  return j;
                claimed = true;
                return { ...j, status: "running" };
              }),
            }),
            job.id,
          );
          if (!claimed) return;
          let status: Job["status"];
          try {
            const directory = dirname(job.output);
            const roots = [
              ...new Set(
                current.current.jobs.filter((j) => dirname(j.output) === directory).flatMap((j) => j.roots),
              ),
            ];
            status = await execute(job, () => cancel.current.has(job.id), roots);
          } catch (e) {
            status = "failed";
            setDetails((v) => ({ ...v, [job.id]: String(e) }));
          }
          await save((v) => ({ ...v, jobs: v.jobs.map((j) => (j.id === job.id ? { ...j, status } : j)) }), job.id);
          cancel.current.delete(job.id);
        },
        () => paused.current,
        budget,
      );
      await writes.current;
      await finishReports(jobs);
    } catch (e) {
      notifyError(String(e));
    } finally {
      paused.current = true;
      setRunning(false);
      setPausing(false);
      setEffective(0);
    }
  }
  async function stop(j: Job) {
    cancel.current.add(j.id);
    await save(
      (v) => ({
        ...v,
        jobs: v.jobs.map((a) => (a.id === j.id && a.status === "queued" ? { ...a, status: "cancelled" } : a)),
      }),
      j.id,
    );
    const status = current.current.jobs.find((a) => a.id === j.id)?.status;
    if (status === "running") {
      await api
        .cancelProtect(j.id)
        .catch(() =>
          notifyError(t("已请求取消，请等待实际结果", "Cancellation requested. Check the final status.")),
        );
    } else {
      cancel.current.delete(j.id);
      if (!running && j.roots?.length) await finishReports([j]);
    }
  }
  const waiting = data.jobs.filter((j) => j.status === "queued");
  const count = waiting.length;
  const activeCount = data.jobs.filter((j) => j.status === "running").length;
  const state = {
    queued: t("等待", "Queued"),
    running: t("执行中", "Running"),
    succeeded: t("已完成", "Completed"),
    failed: t("失败", "Failed"),
    cancelled: t("已取消", "Cancelled"),
    interrupted: t("上次中断", "Interrupted"),
  };
  return (
    <main hidden={!active} className="mx-auto max-w-6xl space-y-5 p-6 text-sm sm:p-8 lg:p-10">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold">{t("工作台", "Workspace")}</h1>
        <span className="rounded-full bg-muted px-3 py-1 text-xs">
          {data.projects.length} {t("个渠道", "channels")} · {count} {t("个等待", "queued")}
        </span>
      </div>
      <div className="inline-flex rounded-xl border bg-muted/40 p-1">
        {[t("项目与队列", "Projects & queue"), t("历史对比", "Compare runs"), t("产物分析", "Inspect")].map(
          (label, i) => (
            <button
              key={label}
              disabled={busy || importing}
              aria-pressed={i === tab}
              className="rounded-lg px-4 py-2 aria-pressed:bg-background aria-pressed:shadow-sm"
              onClick={() => {
                setTab(i);
                show(null);
              }}
            >
              {label}
            </button>
          ),
        )}
      </div>
      <div hidden={tab !== 0} className="space-y-5">
        <div className={line}>
          <label className={line}>
            {t("并发上限", "Worker limit")}
            <SelectInput
              className="w-20"
              value={limit}
              disabled={running || importing}
              onChange={(e) => setLimit(Number(e.target.value))}
            >
              {[1, 2, 3, 4].map((n) => (
                <option key={n}>{n}</option>
              ))}
            </SelectInput>
          </label>
          <span className="text-xs text-muted-foreground">
            {t("按 CPU、可用内存和包体大小自动下调", "Reduced automatically for CPU, memory and package size")}
          </span>
        </div>
        <ChannelImport
          active={active && tab === 0}
          disabled={!ready || busy || running}
          en={en}
          limit={limit}
          projects={data.projects}
          certs={certs}
          profiles={profiles}
          onBusy={setImporting}
          submit={submit}
        />
        <section className={card}>
          <div className={line}>
            <strong className="mr-auto">
              {t("加固队列", "Queue")} · {count} {t("等待", "waiting")}{" "}
              {running && " · " + activeCount + " / " + effective + " " + t("运行中", "active")}
            </strong>
            <AppButton
              size="sm"
              disabled={!ready || busy || importing || pausing || (!running && !count)}
              onClick={() => {
                if (running) {
                  paused.current = true;
                  setPausing(true);
                } else void start(waiting);
              }}
            >
              {running ? t("完成在跑任务后暂停", "Pause after active jobs") : t("运行队列", "Run queue")}
            </AppButton>
          </div>
          <p className="text-xs text-muted-foreground">
            {t(
              "完成后在批次目录生成 HTML 和 JSON 报告。中断项请核对产物后再重试。",
              "HTML and JSON reports are saved in each batch folder. Review interrupted outputs before retrying.",
            )}
          </p>
          <Pager page={page} total={data.jobs.length} change={setPage} />
          {data.jobs.slice(page * 20, page * 20 + 20).map((j) => (
            <div key={j.id} className="space-y-2 border-t pt-3">
              <div className={line}>
                <strong className="mr-auto break-all">
                  {j.config.project} / {j.config.channel}
                </strong>
                <span className={j.status === "failed" ? "text-destructive" : "text-muted-foreground"}>
                  {state[j.status]}
                </span>
              </div>
              <p className="break-all text-xs text-muted-foreground" title={j.output}>
                {basename(j.output)}
              </p>
              {j.status === "running" && (
                <p role="status" className="text-xs text-primary">
                  {step[j.id] || t("复核输入与证书", "Checking input and certificate")}
                </p>
              )}
              {details[j.id] && <p className="break-all text-xs text-destructive">{details[j.id]}</p>}
              {["queued", "running"].includes(j.status) ? (
                <button onClick={() => void stop(j).catch((e) => notifyError(String(e)))}>
                  {t("取消", "Cancel")}
                </button>
              ) : j.status === "succeeded" ? (
                <button onClick={() => void api.showInFolder(j.output).catch((e) => notifyError(String(e)))}>
                  {t("定位产物", "Reveal")}
                </button>
              ) : (
                <button
                  disabled={busy || importing || !ready || running}
                  onClick={() => void action(() => retry(j))}
                >
                  {t("重新预检并重试", "Recheck & retry")}
                </button>
              )}
            </div>
          ))}
        </section>
      </div>
      {tab === 1 && <WorkspaceHistory en={en} revision={revision} />}
      {tab === 2 && (
        <>
          <div className={line}>
            {[false, true].map((dir) => (
              <AppButton
                key={String(dir)}
                disabled={busy || importing}
                size="sm"
                onClick={() =>
                  void action(async () => {
                    const path = dir
                      ? await openDirectoryDialog()
                      : await openFileDialog("SO / APK / AAB", ["so", "apk", "aab"]);
                    if (path) await inspect(path, dir);
                  })
                }
              >
                {dir ? t("分析库目录", "Library folder") : "SO / APK / AAB"}
              </AppButton>
            ))}
            <span className="break-all">{busy ? t("分析中…", "Analyzing…") : basename(source)}</span>
          </div>
          {info && <Inspection info={info} en={en} />}
        </>
      )}
    </main>
  );
}
