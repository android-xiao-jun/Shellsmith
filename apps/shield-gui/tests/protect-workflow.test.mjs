import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import process from "node:process";
import { build } from "esbuild";

const chrome = [process.env.CHROME_BIN, "/usr/bin/google-chrome", "/usr/bin/chromium",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"].find(path => path && existsSync(path));

// 使用隔离浏览器和实际 React Hook，替换桌面 IPC。绕开真实签名、用户配置和设备。
test("APK 和 AAB 同路径换包、乱序预检、取消和重试", { skip: !chrome && "设置 CHROME_BIN 运行" }, async t => {
  const dir = mkdtempSync(resolve(tmpdir(), "protect-ui-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const stub = `
    export const useApplicationSharing = () => ({ isPending: () => false, freeze: () => null });
    export const api = {
      checkApk: (path) => new Promise(resolve => window.requests.push(() => resolve({
        path, verdict: "ready", checks: [], facts: { application_id: window.appId }
      }))),
      checkAab: async () => ({ application_id: window.appId, modules: ["base"], dex_entries: 1 }),
      listByosProfiles: async () => ({ profiles: [] }),
      checkFileExists: async () => { if (window.outputError) throw Error("output check failed"); return false; },
      protectApk: async () => "cancelled"
    };
    export const onTauriEvent = async (name, fn) => {
      window.events[name] = fn;
      return () => { if (window.events[name] === fn) delete window.events[name]; };
    };
    export const defaultRuntimeUi = {}, byosRequirements = {}, openFileDialog = async () => null;
    export const TextInput = "input", SelectInput = "select", AppButton = () => null;
    export const useClipboard = () => ({}), openDirectoryDialog = () => null;
    export const DropZone = AppButton, SelectedApkCard = AppButton, StatusMessage = AppButton;
    export const RuntimeUiSettings = AppButton, CancelProtectButton = AppButton, ProtectProgressPanel = AppButton;
    export const buildPvm2FailureDiagnostic = () => "";
    export const t = (_, key) => key, tf = t, confirm = () => true, getProtectJavaError = () => null;
    export const notifyError = () => {}, notifySuccess = () => {};
  `;
  const entry = `
    import React from "react";
    import { createRoot } from "react-dom/client";
    import { flushSync } from "react-dom";
    import { AabProtectPage } from "./src/pages/aab-protect-page";
    import { useProtectWorkflow } from "./src/hooks/use-protect-workflow";
    const defaults = { runtime_mode: "standard", xop_true_vmp_prefixes: [], xop_pvm2_packer_path: "" };
    window.events = {}; window.requests = []; window.appId = "com.example.first";
    let workflow;
    function View() {
      workflow = useProtectWorkflow({ active: true, locale: "zh", defaults });
      return null;
    }
    const container = document.createElement("div");
    const root = createRoot(container);
    const drop = path => flushSync(() => window.events["tauri://drag-drop"]({ paths: [path] }));
    const tick = () => new Promise(resolve => setTimeout(resolve, 30));
    function check(ok, message) { if (!ok) throw Error(message); }
    async function run() {
      flushSync(() => root.render(React.createElement(View)));
      drop("/a.apk"); drop("/b.apk");
      window.requests[1](); await tick();
      window.requests[0](); await tick();
      check(workflow.preflight?.path === "/b.apk", "旧响应覆盖了新包");
      drop("/b.apk");
      check(window.requests.length === 3 && !workflow.preflight, "重复选包未重新预检");
      window.requests[2](); await tick();
      drop("/invalid.txt");
      check(workflow.preflight?.path === "/b.apk", "误拖清空了预检");
      flushSync(() => {
        workflow.setOfflineKeyOutput("private.json");
        workflow.setNativeSoForceInclude("libdemo.so");
        workflow.setProtectedResourceManifest("resources.json");
      });
      drop("/b.apk");
      window.requests[3](); await tick();
      check(workflow.offlineKeyOutput === "private.json", "同一应用重新选包丢失配置");
      window.appId = "com.example.second";
      drop("/b.apk");
      window.requests[4](); await tick();
      check(!workflow.offlineKeyOutput && !workflow.nativeSoForceInclude &&
            !workflow.protectedResourceManifest, "同路径更换应用残留旧配置");
      flushSync(() => workflow.setOfflineKeyOutput("second.json"));
      await workflow.start(); await tick();
      check(workflow.state === "cancelled" && !workflow.error, "取消被误判");
      flushSync(workflow.retry);
      check(window.requests.length === 6 && workflow.offlineKeyOutput === "second.json", "重试未保留配置或未预检");
      window.requests[5](); await tick();
      check(workflow.offlineKeyOutput === "second.json", "重试预检后配置丢失");
      window.outputError = true;
      await workflow.start(); await tick();
      check(workflow.state === "failed" && workflow.error.includes("output check failed"), "确认阶段失败被重置");
      flushSync(workflow.retry);
      window.appId = null;
      window.requests[6](); await tick();
      check(!workflow.offlineKeyOutput, "身份无法确认仍沿用原应用配置");
      drop("/b.apk");
      flushSync(workflow.resetSelection);
      window.requests[7](); await tick();
      check(!workflow.input && !workflow.preflight && !workflow.offlineKeyOutput &&
            !workflow.nativeSoForceInclude && !workflow.protectedResourceManifest, "重置后残留旧配置");
      flushSync(() => root.render(React.createElement(AabProtectPage, { active: true, locale: "zh", certificates: [] })));
      window.appId = "com.example.first";
      drop("/app.aab"); await tick();
      const manifest = () => container.querySelector('input[aria-label="protectedResourceManifest"]');
      const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
      setValue.call(manifest(), "resources.json");
      manifest().dispatchEvent(new Event("input", { bubbles: true })); await tick();
      drop("/app.aab"); await tick();
      check(manifest().value === "resources.json", "同一 AAB 应用丢失资源清单");
      window.appId = "com.example.second";
      drop("/app.aab"); await tick();
      check(manifest().value === "", "同路径 AAB 换应用残留资源清单");
    }
    run().then(() => document.body.textContent = "PASS", error => document.body.textContent = String(error));
  `;
  await build({
    jsx: "automatic", stdin: { contents: entry, resolveDir: process.cwd() }, bundle: true, outfile: resolve(dir, "app.js"),
    plugins: [{ name: "desktop-stubs", setup(builder) {
      builder.onResolve({ filter: /^@/ }, ({ path }) => path === "@/lib/path"
        ? { path: resolve("src/lib/path.ts") } : { namespace: "mock", path: "ipc" });
      builder.onLoad({ filter: /.*/, namespace: "mock" }, () => ({ contents: stub }));
    } }],
  });
  const page = resolve(dir, "index.html");
  writeFileSync(page, '<meta charset="UTF-8"><body><script src="app.js"></script>');
  const html = execFileSync(chrome, ["--headless", "--disable-background-networking", "--no-first-run",
    "--user-data-dir=" + resolve(dir, "profile"), "--virtual-time-budget=3000", "--dump-dom",
    pathToFileURL(page).href], { encoding: "utf8", timeout: 30000, stdio: ["ignore", "pipe", "pipe"] });
  assert.match(html, /<body>PASS<\/body>/);
});
