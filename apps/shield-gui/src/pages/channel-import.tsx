import { useCallback, useEffect, useRef, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { AppButton, SelectInput, TextInput } from "@/components/app/common";
import { onTauriEvent, openDirectoryDialog, type DragDropPayload } from "@/lib/tauri";
import { basename, fileStem } from "@/lib/path";
import { notifyError, notifySuccess } from "@/lib/notify";
import {
  allocate,
  blank,
  bundle,
  prepare,
  pool,
  scanPackages,
  upsert,
  type Channel,
  type Job,
  type Package,
  type Scan,
} from "@/lib/workspace";

type Choice = { id: string; name: string };
type Row = { file: Package; enabled: boolean; channel: string; override: Partial<Channel> };
type Props = {
  active: boolean;
  en: boolean;
  disabled: boolean;
  projects: Channel[];
  certs: Choice[];
  profiles: Choice[];
  limit: number;
  onBusy: (value: boolean) => void;
  submit: (projects: Channel[], jobs: Job[], run: boolean) => Promise<void>;
};
export function Pager({ page, total, change }: { page: number; total: number; change: (n: number) => void }) {
  if (total <= 20) return null;
  return (
    <div className="flex items-center justify-center gap-4">
      <AppButton size="sm" disabled={!page} onClick={() => change(page - 1)}>
        ←
      </AppButton>
      {page + 1} / {Math.ceil(total / 20)}
      <AppButton size="sm" disabled={(page + 1) * 20 >= total} onClick={() => change(page + 1)}>
        →
      </AppButton>
    </div>
  );
}

export function ChannelImport({ active, en, disabled, projects, certs, profiles, limit, submit, onBusy }: Props) {
  const t = (zh: string, english: string) => (en ? english : zh);
  const [scan, setScan] = useState<Scan>();
  const [rows, setRows] = useState<Row[]>([]);
  const [defaults, setDefaults] = useState(blank);
  const [page, setPage] = useState(0);
  const [busy, setBusy] = useState("");
  const lock = useRef(false);
  const [errors, setErrors] = useState<string[]>([]);
  const [recursive, setRecursive] = useState(true);
  const selected = rows.filter((r) => r.enabled);
  const nAab = selected.filter((r) => bundle(r.file.input)).length;
  const shared = (patch: Partial<Channel>) => {
    setDefaults((c) => ({ ...c, ...patch }));
    setErrors([]);
  };
  const patchRow = (row: Row, patch: Partial<Row>) => {
    setRows((old) => old.map((r) => (r === row ? { ...r, ...patch } : r)));
    setErrors([]);
  };
  const resolved = (row: Row): Channel => {
    const { input } = row.file;
    const channel = row.channel.trim();
    const saved = projects.find(
      (p) => p.project === defaults.project.trim() && p.channel === channel && bundle(input) === bundle(p.input),
    );
    return { ...defaults, identity: saved?.identity ?? "", ...row.override, channel, input };
  };
  function reuse(project: string) {
    const saved = projects.filter((p) => p.project === project);
    if (!saved.length) return;
    const { directory, certificate, profile } = saved[0];
    shared({ project, directory, certificate, profile, local_bundle: false, delivery: false, runtime_cert: "" });
    setRows(
      rows.map((r) => {
        const match = saved.find(
          (p) => p.channel === r.channel.trim() && bundle(p.input) === bundle(r.file.input),
        );
        if (!match) return { ...r, override: {} };
        const { certificate, profile, prefixes, runtime_cert, delivery, byos } = match;
        return {
          ...r,
          override: {
            certificate,
            profile,
            prefixes,
            runtime_cert,
            delivery,
            byos: bundle(r.file.input) ? "" : byos,
          },
        };
      }),
    );
  }
  const load = useCallback(
    async (paths: string[], deep: boolean) => {
      if (lock.current || !paths.length) return;
      lock.current = true;
      onBusy(true);
      setBusy(en ? "Scanning…" : "正在扫描并去重…");
      try {
        const result = await scanPackages(paths, deep);
        setScan(result);
        setRows(result.files.map((file) => ({ file, enabled: true, channel: file.channel, override: {} })));
        setPage(0);
        setErrors([]);
        const project = result.files.length ? fileStem(result.files[0].input).split(/[-_.]/)[0] : "";
        setDefaults((c) => ({
          ...blank,
          project: c.project || project,
          certificate: c.certificate,
          profile: c.profile,
          directory: result.directory,
        }));
      } catch (e) {
        notifyError(String(e));
      } finally {
        lock.current = false;
        onBusy(false);
        setBusy("");
      }
    },
    [en, onBusy],
  );
  useEffect(() => {
    if (!active || disabled) return;
    const unlisten = onTauriEvent<DragDropPayload>("tauri://drag-drop", ({ paths }) => {
      if (paths?.length) void load(paths, recursive);
    });
    return () => {
      void unlisten.then((stop) => stop());
    };
  }, [active, disabled, recursive, load]);
  async function pick(folder: boolean) {
    try {
      const paths = folder
        ? await openDirectoryDialog()
        : await open({ multiple: true, filters: [{ name: "APK / AAB", extensions: ["apk", "aab"] }] });
      if (paths) await load(typeof paths === "string" ? [paths] : paths, recursive);
    } catch (e) {
      notifyError(String(e));
    }
  }
  async function queue(mode: "save" | "queue" | "run") {
    if (!scan || !selected.length || lock.current) return;
    lock.current = true;
    onBusy(true);
    setErrors([]);
    try {
      const jobs: Job[] = [];
      const failures: string[] = [];
      let done = 0;
      const progress = () => setBusy(t("预检", "Checking") + " " + done + " / " + selected.length);
      progress();
      await pool(selected, Math.min(2, limit, scan.limit), async (r, i) => {
        try {
          jobs[i] = await prepare(resolved(r), r.file, null);
        } catch (e) {
          failures.push(basename(r.file.input) + " · " + String(e));
        }
        done++;
        progress();
      });
      if (failures.length) {
        setErrors(failures);
        return;
      }
      const next = upsert(
        projects,
        jobs.map((job) => job.config),
      );
      await submit(next, mode === "save" ? [] : await allocate(jobs), mode === "run");
      if (mode === "save") notifySuccess(t("渠道配置已保存", "Channels saved"));
      else {
        setRows([]);
        setScan(undefined);
      }
    } catch (e) {
      setErrors([String(e)]);
    } finally {
      lock.current = false;
      onBusy(false);
      setBusy("");
    }
  }
  const selectCert = (c: Channel, update: (patch: Partial<Channel>) => void) => (
    <SelectInput
      aria-label={t("签名证书", "Certificate")}
      value={c.certificate}
      onChange={(e) => update({ certificate: e.target.value })}
    >
      <option value="">{t("选择签名证书", "Choose certificate")}</option>
      {certs.map((v) => (
        <option key={v.id} value={v.id}>
          {v.name}
        </option>
      ))}
    </SelectInput>
  );
  const selectProfile = (c: Channel, update: (patch: Partial<Channel>) => void) => (
    <SelectInput
      aria-label={t("加固策略", "Profile")}
      value={c.profile}
      onChange={(e) => update({ profile: e.target.value as Channel["profile"] })}
    >
      <option value="compat">{t("兼容优先", "Compatible")}</option>
      <option value="balanced">{t("均衡", "Balanced")}</option>
      <option value="strict">{t("严格", "Strict")}</option>
    </SelectInput>
  );
  const play = (c: Channel, update: (patch: Partial<Channel>) => void) => (
    <div className="space-y-2">
      <TextInput
        disabled={c.local_bundle}
        placeholder={t("Play 最终签名证书 SHA-256", "Play signing certificate SHA-256")}
        value={c.runtime_cert}
        onChange={(e) => update({ runtime_cert: e.target.value.replace(/[:\s]/g, "") })}
      />
      <div className="flex flex-wrap gap-4 text-xs">
        <label>
          <input type="checkbox" checked={c.delivery} onChange={(e) => update({ delivery: e.target.checked })} />{" "}
          Play Delivery
        </label>
        <label>
          <input
            type="checkbox"
            checked={c.local_bundle}
            onChange={(e) => update({ local_bundle: e.target.checked })}
          />{" "}
          {t("仅本地测试，绑定上传证书", "Local tests only · use upload certificate")}
        </label>
      </div>
    </div>
  );
  return (
    <fieldset disabled={disabled || !!busy} className="min-w-0 space-y-4 rounded-2xl border bg-card p-5 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-dashed bg-muted/30 p-4">
        <div>
          <h2 className="font-semibold">{t("导入渠道包", "Import channel builds")}</h2>
          <p className="mt-1 text-xs text-muted-foreground">
            {t("拖入打包目录或多个 APK、AAB，单批最多 200 个", "Drop a folder or up to 200 APK / AAB files")}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="mr-2 text-xs">
            <input type="checkbox" checked={recursive} onChange={(e) => setRecursive(e.target.checked)} />{" "}
            {t("含子目录", "Recursive")}
          </label>
          <AppButton size="sm" variant="secondary" onClick={() => void pick(false)}>
            {t("多选文件", "Select files")}
          </AppButton>
          <AppButton size="sm" variant="primary" onClick={() => void pick(true)}>
            {t("选择目录", "Choose folder")}
          </AppButton>
        </div>
      </div>
      {!!scan?.skipped.length && (
        <details className="max-h-36 overflow-auto break-all text-xs text-muted-foreground">
          <summary className="cursor-pointer">
            {t("已跳过", "Skipped")} · {scan.skipped.length}
          </summary>
          {scan.skipped.map((v, i) => (
            <p key={i}>{v}</p>
          ))}
        </details>
      )}
      {scan && !rows.length && <p>{t("没有可导入的原包", "No eligible inputs")}</p>}
      {scan && !!rows.length && (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <label className="grid gap-1">
              {t("项目", "Project")}
              <TextInput
                value={defaults.project}
                onChange={(e) => {
                  shared({ project: e.target.value });
                  setRows(rows.map((r) => ({ ...r, override: {} })));
                }}
              />
            </label>
            <label className="grid gap-1">
              {t("按渠道复用配置", "Apply saved settings")}
              <SelectInput value="" onChange={(e) => reuse(e.target.value)}>
                <option value="">{t("选择已保存项目", "Saved projects")}</option>
                {[...new Set(projects.map((p) => p.project))].map((p) => (
                  <option key={p}>{p}</option>
                ))}
              </SelectInput>
            </label>
            <label className="grid gap-1">
              {t("默认证书", "Default certificate")}
              {selectCert(defaults, shared)}
            </label>
            <label className="grid gap-1">
              {t("默认策略", "Default profile")}
              {selectProfile(defaults, shared)}
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span>{t("输出目录", "Destination")}</span>
            <span className="min-w-32 flex-1 break-all text-xs text-muted-foreground">
              {defaults.directory} / batch-…
            </span>
            <AppButton
              size="sm"
              onClick={() =>
                void openDirectoryDialog()
                  .then((directory) => directory && shared({ directory }))
                  .catch((e) => notifyError(String(e)))
              }
            >
              {t("更改", "Change")}
            </AppButton>
          </div>
          {nAab > 0 && (
            <div className="space-y-2 rounded-xl bg-muted/40 p-3">
              <strong>AAB · Google Play</strong>
              {play(defaults, shared)}
            </div>
          )}
          <div className="flex flex-wrap justify-between gap-2">
            <strong>
              {t("预览", "Preview")} · {selected.length - nAab} APK / {nAab} AAB
            </strong>
            <span className="text-xs text-muted-foreground">
              {t("渠道名可编辑，原包保持不变", "Editable labels · originals untouched")}
            </span>
          </div>
          <div className="divide-y">
            {rows.slice(page * 20, page * 20 + 20).map((row) => {
              const c = resolved(row);
              const update = (patch: Partial<Channel>) =>
                patchRow(row, { override: { ...row.override, ...patch } });
              return (
                <div
                  key={row.file.input}
                  className="grid items-start gap-3 py-3 md:grid-cols-[auto_minmax(0,1.4fr)_minmax(7rem,0.8fr)_minmax(0,1fr)]"
                >
                  <input
                    type="checkbox"
                    className="mt-2"
                    aria-label={basename(c.input)}
                    checked={row.enabled}
                    onChange={(e) => patchRow(row, { enabled: e.target.checked })}
                  />
                  <div className="min-w-0 break-all" title={c.input}>
                    {basename(c.input)}
                    <p className="mt-1 text-xs text-muted-foreground">→ {row.file.filename}</p>
                  </div>
                  <TextInput
                    aria-label={t("渠道", "Channel")}
                    value={row.channel}
                    onChange={(e) => patchRow(row, { channel: e.target.value })}
                  />
                  <details className="min-w-0 space-y-2">
                    <summary className="cursor-pointer break-all py-1 text-xs">
                      {Object.keys(row.override).length ? t("独立", "Custom") : t("默认", "Default")} ·{" "}
                      {certs.find((v) => v.id === c.certificate)?.name || "—"} / {c.profile}
                    </summary>
                    {selectCert(c, update)}
                    {selectProfile(c, update)}
                    {!bundle(c.input) && (
                      <SelectInput
                        aria-label="BYOS"
                        value={c.byos}
                        onChange={(e) => update({ byos: e.target.value })}
                      >
                        <option value="">{t("不使用 BYOS", "No BYOS")}</option>
                        {profiles.map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.name}
                          </option>
                        ))}
                      </SelectInput>
                    )}
                    <TextInput
                      placeholder={t("方法前缀，可选", "Optional prefixes")}
                      value={c.prefixes}
                      onChange={(e) => update({ prefixes: e.target.value })}
                    />
                    {bundle(c.input) && play(c, update)}
                    <button type="button" onClick={() => patchRow(row, { override: {} })}>
                      {t("恢复默认", "Reset")}
                    </button>
                  </details>
                </div>
              );
            })}
          </div>
          <Pager page={page} total={rows.length} change={setPage} />
          <div className="flex flex-wrap items-center justify-end gap-2">
            <span className="mr-auto text-xs text-muted-foreground">
              {t("预计并发", "Estimated concurrency")} · {Math.min(selected.length, limit, scan.limit)}
            </span>
            {(["save", "queue", "run"] as const).map((mode, i) => (
              <AppButton
                key={mode}
                size="sm"
                variant={i === 2 ? "primary" : "secondary"}
                disabled={!selected.length}
                onClick={() => void queue(mode)}
              >
                {[t("保存配置", "Save"), t("仅加入队列", "Queue only"), t("预检并批量加固", "Check & run")][i]}
              </AppButton>
            ))}
          </div>
        </>
      )}
      {busy && <p role="status">{busy}</p>}
      {!!errors.length && (
        <div role="alert" className="max-h-40 overflow-auto break-all text-xs text-destructive">
          {errors.map((v, i) => (
            <p key={i}>{v}</p>
          ))}
        </div>
      )}
    </fieldset>
  );
}
