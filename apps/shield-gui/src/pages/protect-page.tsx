import { byosRequirements, defaultRuntimeUi } from "@/lib/tauri";
import { useEffect, useMemo, useRef, useState } from "react";
import { Clipboard, FolderOpen, RotateCcw } from "lucide-react";
import { AppButton, DropZone, SelectedApkCard, StatusMessage, TextInput } from "@/components/app/common";
import { ByosSettings } from "@/components/app/byos-settings";
import { ProtectConfigurationPanel } from "@/components/app/protect-configuration-panel";
import { ApplicationSharingCheckbox } from "@/components/app/application-sharing-checkbox";
import { PreflightSummary } from "@/components/app/preflight-summary";
import { CancelProtectButton, ProtectProgressPanel } from "@/components/app/protect-progress-panel";
import { useClipboard } from "@/hooks/use-clipboard";
import { useProtectWorkflow } from "@/hooks/use-protect-workflow";
import { basename } from "@/lib/path";
import { buildProtectDiagnostic } from "@/lib/protect-diagnostic";
import { notifyError } from "@/lib/notify";
import { t, tf, type Locale } from "@/lib/i18n";
import { api, openDirectoryDialog, openFileDialog, type BuildInfo, type ByosProfiles, type CertificateRecord, type ProtectDefaults } from "@/lib/tauri";

export function ProtectPage({
  active,
  locale,
  certificates,
  defaultCertificate,
  certificatesLoaded,
  buildInfo,
  runtimeInfoLoaded,
  configLoaded,
  protectDefaults,
  onProtectDefaultsChange,
  onOpenCertificates,
}: {
  active: boolean;
  locale: Locale;
  certificates: CertificateRecord[];
  defaultCertificate: CertificateRecord | null;
  certificatesLoaded: boolean;
  buildInfo: BuildInfo | null;
  runtimeInfoLoaded: boolean;
  configLoaded: boolean;
  protectDefaults: ProtectDefaults;
  onProtectDefaultsChange: (defaults: ProtectDefaults) => void;
  onOpenCertificates: () => void;
}) {
  const { copiedLabel, copy } = useClipboard(locale);
  const [signAfterProtect, setSignAfterProtect] = useState(false);
  const [selectedCertificateId, setSelectedCertificateId] = useState("");
  const [byos, setByos] = useState<ByosProfiles>({ profiles: [], selectedId: null });
  const [byosSaving, setByosSaving] = useState(false);
  const [byosLoaded, setByosLoaded] = useState(false);
  const [byosLoadError, setByosLoadError] = useState("");
  const initialized = useRef(false);
  const certificateInitialized = useRef(false);

  useEffect(() => {
    let active = true;
    void api.listByosProfiles().then((saved) => {
      if (active) setByos(saved);
    }).catch((error) => {
      if (active) setByosLoadError(String(error));
    }).finally(() => {
      if (active) setByosLoaded(true);
    });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!configLoaded || !certificatesLoaded || initialized.current) return;
    initialized.current = true;
    setSignAfterProtect(protectDefaults.sign_after_protect ?? Boolean(defaultCertificate?.auto_sign_enabled));
  }, [certificatesLoaded, configLoaded, defaultCertificate, protectDefaults.sign_after_protect]);

  useEffect(() => {
    if (!configLoaded || !certificatesLoaded) return;
    setSelectedCertificateId((current) => {
      if (certificateInitialized.current && certificates.some((item) => item.id === current)) {
        return current;
      }
      certificateInitialized.current = true;
      const preferred = protectDefaults.certificate_id;
      if (preferred && certificates.some((item) => item.id === preferred)) {
        return preferred;
      }
      return defaultCertificate?.id ?? certificates[0]?.id ?? "";
    });
  }, [certificates, certificatesLoaded, configLoaded, defaultCertificate, protectDefaults.certificate_id]);

  const signingCertificate = useMemo(
    () => signAfterProtect ? certificates.find((item) => item.id === selectedCertificateId) ?? null : null,
    [certificates, selectedCertificateId, signAfterProtect],
  );
  const byosProfile = byos.profiles.find((profile) => profile.id === byos.selectedId) ?? null;
  const workflow = useProtectWorkflow({ active, locale, certificate: signingCertificate, buildInfo, byosProfile, defaults: protectDefaults });
  const locked = workflow.taskLocked || workflow.state === "prechecking" || workflow.state === "running";

  function updateDefaults(patch: Partial<ProtectDefaults>) {
    onProtectDefaultsChange({ ...protectDefaults, ...patch });
  }

  function changeByos(saved: ByosProfiles) {
    setByos(saved);
    setByosLoadError("");
  }

  function updateSignAfterProtect(value: boolean) {
    setSignAfterProtect(value);
    updateDefaults({ sign_after_protect: value });
  }

  async function restoreRecommended() {
    setByosSaving(true);
    try {
      await api.selectByosProfile(null);
      changeByos({ ...byos, selectedId: null });
    } catch (error) {
      notifyError(String(error));
      return;
    } finally {
      setByosSaving(false);
    }
    workflow.setPvm2RequiredMethods("");
    const recommended: ProtectDefaults = {
      runtime_ui: defaultRuntimeUi,
      runtime_mode: "standard",
      environment_policy: "compatible",
      protection_profile: "balanced",
      ai_resistance: "balanced",
      xop_pvm2_packer_path: "",
      xop_true_vmp_prefixes: [],
      sign_after_protect: null,
      certificate_id: null,
      output_directory_mode: "source",
      fixed_output_directory: "",
    };
    setSignAfterProtect(Boolean(defaultCertificate?.auto_sign_enabled));
    onProtectDefaultsChange(recommended);
  }

  async function chooseOutputDirectory() {
    const path = await openDirectoryDialog(workflow.fixedOutputDirectory || workflow.outputDirectory);
    if (!path) return;
    workflow.setFixedOutputDirectory(path);
    updateDefaults({ output_directory_mode: "fixed", fixed_output_directory: path });
  }

  async function chooseXopPvm2Packer() {
    const path = await openFileDialog("JAR", ["jar"]);
    if (!path) return;
    workflow.setXopPvm2PackerPath(path);
    updateDefaults({ xop_pvm2_packer_path: path });
  }

  const filenameMessage = workflow.outputFilenameError === "empty"
    ? t(locale, "outputFilenameRequired")
    : workflow.outputFilenameError === "invalid" ? t(locale, "outputFilenameInvalid") : "";
  const hasCustomPvmPacker = Boolean(workflow.xopPvm2PackerPath.trim());
  const hasBundledPvmPacker = Boolean(buildInfo?.xop_pvm2_packer_bundled);
  const hasPvmPacker = hasCustomPvmPacker || hasBundledPvmPacker;
  const hasPvmSelection = workflow.xopTrueVmpPrefixes.length > 0 || Boolean(workflow.pvm2RequiredMethods.trim());
  const pvmPrefixesValid = workflow.xopTrueVmpPrefixes.every((prefix) => prefix.length >= 6 && prefix.startsWith("L") && (prefix.endsWith("/") || prefix.endsWith(";")) && !prefix.includes(".."));
  const pvmJavaReady = (buildInfo?.java_major ?? 0) >= (buildInfo?.xop_pvm2_min_java_major ?? 17);
  const pvmReady = workflow.runtimeMode === "standard" && hasPvmPacker && hasPvmSelection && pvmPrefixesValid && pvmJavaReady;
  const usingRecommendedProtection = !byos.selectedId && !byosLoadError && workflow.runtimeMode === "standard"
    && workflow.environmentPolicy === "compatible"
    && workflow.protectionProfile === "balanced"
    && workflow.aiResistance === "balanced"
    && !hasCustomPvmPacker
    && !hasPvmSelection
    && JSON.stringify(workflow.runtimeUi) === JSON.stringify(defaultRuntimeUi);
  const pvmConfigurationIncomplete = (hasCustomPvmPacker && !hasPvmSelection) || (hasPvmSelection && !hasPvmPacker);
  const byosRequired = byosProfile ? byosRequirements[byosProfile.authMode] : null;
  const byosIncompatible = byosRequired && (workflow.runtimeMode !== "standard" || (workflow.preflight?.facts.min_sdk ?? 0) < byosRequired.minSdk);
  const byosUnavailable = byosLoaded && (Boolean(byosLoadError) || Boolean(byos.selectedId && !byosProfile));
  const startDisabled = !configLoaded || !byosLoaded || byosSaving || byosUnavailable || byosIncompatible || workflow.sharing.pending || !runtimeInfoLoaded || !workflow.preflight || Boolean(workflow.precheck) || workflow.state === "prechecking"
    || workflow.preflight?.verdict === "blocked"
    || Boolean(workflow.outputFilenameError) || (signAfterProtect && !signingCertificate)
    || (workflow.outputDirectoryMode === "fixed" && !workflow.fixedOutputDirectory)
    || pvmConfigurationIncomplete || (hasPvmSelection && (!pvmPrefixesValid || !pvmJavaReady))
    || (workflow.protectionProfile === "strict" && !pvmReady);
  const copyDiagnostic = () => void copy(buildProtectDiagnostic({
    preflight: workflow.preflight,
    locale,
    runtimeMode: workflow.runtimeMode,
    environmentPolicy: workflow.environmentPolicy,
    protectionProfile: workflow.protectionProfile,
    aiResistance: workflow.aiResistance,
    xopPvm2Configured: pvmReady,
    currentStep: workflow.currentStep,
    failed: workflow.state === "failed",
    pvm2Failure: workflow.pvm2Failure,
  }));
  const diagnosticCopyLabel = copiedLabel === t(locale, "copied") ? copiedLabel : t(locale, "copyDiagnosticSummary");
  const minSdk = workflow.preflight?.facts.min_sdk;
  const sharingControl = <ApplicationSharingCheckbox locale={locale} operation="protect" checked={workflow.sharing.enabled} disabled={workflow.sharing.disabled || locked} onChange={workflow.sharing.change} />;
  const runtimeModeGuidance = minSdk !== null && minSdk !== undefined
    ? workflow.runtimeMode === "standard" && minSdk <= 20
      ? tf(locale, "runtimeModeNeedsLegacyGuidance", { minSdk })
      : workflow.runtimeMode === "android_api19" && minSdk >= 21
        ? tf(locale, "runtimeModeLegacyOptionalGuidance", { minSdk })
        : undefined
    : undefined;

  return (
    <section className="min-h-full px-6 py-8 sm:px-8 lg:px-10 lg:py-9">
      {!workflow.hasInput ? (
        <div className="mx-auto w-full max-w-5xl">
          <header className="max-w-2xl">
            <h1 className="text-[28px] font-semibold tracking-tight">{t(locale, "protectTitle")}</h1>
            <p className="mt-2 text-[14px] leading-6 text-muted-foreground">{t(locale, "protectDesc")}</p>
          </header>
          <div className="mt-7">
            <DropZone locale={locale} active={workflow.dragActive} title={t(locale, "dropApk")} subtitle={t(locale, "onlyApk")} onBrowse={workflow.browse} />
          </div>
          {workflow.warning && <div className="mt-5"><StatusMessage kind="warning">{workflow.warning}</StatusMessage></div>}
        </div>
      ) : (
        <div className="mx-auto w-full max-w-6xl">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="min-w-0"><h1 className="text-[28px] font-semibold">{t(locale, "protectTitle")}</h1><p className="mt-1 truncate text-sm text-muted-foreground">{basename(workflow.input)}</p></div>
            {workflow.state === "running" && workflow.taskId ? (
              <CancelProtectButton locale={locale} taskId={workflow.taskId} />
            ) : (workflow.state === "done" || workflow.state === "failed" || workflow.state === "cancelled") && (
              <div className="flex gap-2">
                {workflow.state !== "done" && <AppButton onClick={workflow.retry}>{t(locale, "retryProtect")}</AppButton>}
                <AppButton variant="secondary" onClick={workflow.resetSelection}><RotateCcw className="h-4 w-4" />{t(locale, "protectAnother")}</AppButton>
              </div>
            )}
          </div>

          <div className="mt-8 grid gap-5 lg:grid-cols-[minmax(0,1fr)_340px]">
            <div className="space-y-4">
              <SelectedApkCard locale={locale} path={workflow.input} disabled={locked} onChange={workflow.browse} />
              <div className="rounded-[14px] border bg-card p-4">
                <label className="field-label" htmlFor="protect-output-name">{t(locale, "outputFilename")}</label>
                <TextInput id="protect-output-name" className="mt-2 font-mono" value={workflow.outputFilename} disabled={locked} onChange={(event) => workflow.setOutputFilename(event.target.value)} />
                {filenameMessage && <p className="mt-2 text-xs text-destructive">{filenameMessage}</p>}
                <div className="mt-3 flex items-start justify-between gap-3 rounded-xl bg-muted/50 p-3">
                  <div className="min-w-0"><div className="text-xs font-medium text-muted-foreground">{t(locale, "saveLocation")}</div><div className="path-text mt-1">{workflow.outputDirectory}</div></div>
                  {!locked && <AppButton size="sm" variant="secondary" onClick={() => void chooseOutputDirectory()}><FolderOpen className="h-4 w-4" />{t(locale, "change")}</AppButton>}
                </div>
              </div>
              <PreflightSummary locale={locale} loading={workflow.state === "prechecking"} report={workflow.preflight} onCopyDiagnostic={copyDiagnostic} copyLabel={diagnosticCopyLabel} />
              {workflow.excludedAbis.length > 0 && <StatusMessage kind="warning">{tf(locale, "excludedAbiSummary", { abis: workflow.excludedAbis.join("、") })}</StatusMessage>}
              {workflow.warning && <StatusMessage kind="warning">{workflow.warning}</StatusMessage>}
              {workflow.precheck && <StatusMessage kind="error"><b>{t(locale, "precheckFailed")}：</b>{workflow.precheck}</StatusMessage>}
              {workflow.state === "done" && <StatusMessage kind="success" action={<AppButton size="sm" variant="secondary" onClick={() => void api.showInFolder(workflow.output)}><FolderOpen className="h-4 w-4" />{t(locale, "showInFolder")}</AppButton>}>{t(locale, "done")}</StatusMessage>}
              {byosUnavailable && <StatusMessage kind="warning">{locale === "en" ? "The saved BYOS service is unavailable. Choose a service or explicitly switch to offline mode in protection settings." : "上次使用的 BYOS 服务不可用。请在加固设置中重新选择服务，或切换到本地离线。"}{byosLoadError && ` ${byosLoadError}`}</StatusMessage>}
              {byosIncompatible && <StatusMessage kind="warning">{locale === "zh" ? `所选 BYOS 配置要求 APK 的 minSdkVersion 至少为 ${byosRequired.minSdk}（${byosRequired.platform}），并使用标准运行时。请选择符合条件的 APK，或切回本地离线。` : `Selected BYOS mode requires minSdkVersion ${byosRequired.minSdk} (${byosRequired.platform}) and the standard runtime. Choose a compatible APK or switch to offline mode.`}</StatusMessage>}
              {workflow.error && <StatusMessage kind="error" action={<AppButton size="sm" variant="secondary" onClick={copyDiagnostic}><Clipboard className="h-4 w-4" />{diagnosticCopyLabel}</AppButton>}><b>{t(locale, "errorDetail")}：</b>{workflow.error}</StatusMessage>}
            </div>
            {workflow.showProgress ? (
              <div className="space-y-3">
              <ProtectProgressPanel locale={locale} state={workflow.state} currentStep={workflow.currentStep} currentDetail={workflow.currentDetail} steps={workflow.steps} showProgress startedAt={workflow.startedAt} finishedAt={workflow.finishedAt} />
              {sharingControl}
              </div>
            ) : (
              <ProtectConfigurationPanel
                byosProfile={byosProfile} byosLoaded={byosLoaded} byosUnavailable={byosUnavailable}
                byosSettings={<ByosSettings
                  value={byos}
                  onChange={changeByos}
                  onSavingChange={setByosSaving}
                  locale={locale}
                  disabled={locked || !byosLoaded}
                />}
                runtimeUi={workflow.runtimeUi}
                onRuntimeUiChange={(value) => { workflow.setRuntimeUi(value); updateDefaults({ runtime_ui: value }); }}
                locale={locale} disabled={locked || byosSaving || !byosLoaded} startDisabled={startDisabled}
                sharingControl={sharingControl}
                runtimeMode={workflow.runtimeMode} runtimeModeGuidance={runtimeModeGuidance} environmentPolicy={workflow.environmentPolicy}
                protectionProfile={workflow.protectionProfile} aiResistance={workflow.aiResistance}
                usingRecommendedProtection={usingRecommendedProtection}
                xopPvm2PackerPath={workflow.xopPvm2PackerPath} xopTrueVmpPrefixesText={workflow.xopTrueVmpPrefixesText} xopTrueVmpPrefixes={workflow.xopTrueVmpPrefixes}
                pvm2RequiredMethods={workflow.pvm2RequiredMethods} onPvm2RequiredMethodsChange={workflow.setPvm2RequiredMethods}
                protectRouteAssets={workflow.protectRouteAssets} onProtectRouteAssetsChange={workflow.setProtectRouteAssets}
                protectedResourceManifest={workflow.protectedResourceManifest} onProtectedResourceManifestChange={workflow.setProtectedResourceManifest}
                nativeVmpEvidence={workflow.nativeVmpEvidence} onNativeVmpEvidenceChange={workflow.setNativeVmpEvidence}
                offlineKeyOutput={workflow.offlineKeyOutput} onOfflineKeyOutputChange={workflow.setOfflineKeyOutput}
                nativeSoForceInclude={workflow.nativeSoForceInclude} onNativeSoForceIncludeChange={workflow.setNativeSoForceInclude}
                xopPvm2BuiltInAvailable={hasBundledPvmPacker} xopPvm2JavaReady={pvmJavaReady} xopPvm2MinJavaMajor={buildInfo?.xop_pvm2_min_java_major ?? 17}
                signAfterProtect={signAfterProtect} selectedCertificateId={selectedCertificateId} certificates={certificates}
                outputDirectoryMode={workflow.outputDirectoryMode} fixedOutputDirectory={workflow.fixedOutputDirectory}
                onRuntimeModeChange={(value) => { workflow.setRuntimeMode(value); updateDefaults({ runtime_mode: value }); }}
                onEnvironmentPolicyChange={(value) => { workflow.setEnvironmentPolicy(value); updateDefaults({ environment_policy: value }); }}
                onProtectionProfileChange={(value) => { workflow.setProtectionProfile(value); updateDefaults({ protection_profile: value }); }}
                onAiResistanceChange={(value) => { workflow.setAiResistance(value); updateDefaults({ ai_resistance: value }); }}
                onXopPvm2PackerPathChange={(value) => { workflow.setXopPvm2PackerPath(value); updateDefaults({ xop_pvm2_packer_path: value }); }}
                onUseBuiltInXopPvm2Packer={() => { workflow.setXopPvm2PackerPath(""); updateDefaults({ xop_pvm2_packer_path: "" }); }}
                onXopTrueVmpPrefixesTextChange={(value) => {
                  workflow.setXopTrueVmpPrefixesText(value);
                  updateDefaults({ xop_true_vmp_prefixes: value.split(/[,\s]+/).map((prefix) => prefix.trim()).filter(Boolean) });
                }}
                onChooseXopPvm2Packer={() => void chooseXopPvm2Packer()}
                onSignAfterProtectChange={updateSignAfterProtect} onCertificateChange={(value) => { setSelectedCertificateId(value); updateDefaults({ certificate_id: value || null }); }}
                onOutputDirectoryModeChange={(value) => { workflow.setOutputDirectoryMode(value); updateDefaults({ output_directory_mode: value }); }}
                onChooseDirectory={() => void chooseOutputDirectory()} onOpenCertificates={onOpenCertificates}
                onRestoreRecommended={() => void restoreRecommended()} onStart={() => { if (!startDisabled) void workflow.start(); }}
              />
            )}
          </div>
        </div>
      )}
    </section>
  );
}
