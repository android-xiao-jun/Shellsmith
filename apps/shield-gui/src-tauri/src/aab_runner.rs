use crate::app_paths::{
    find_aapt2_path, find_apksigner_path, find_apktool_path, find_bundletool_path,
    find_resources_path, find_xop_pvm2_packer_path, strip_unc_prefix,
};
use crate::cert_store::CertificateRecord;
use crate::failure_diagnostic::ExecutionFailure;
use crate::protect_runner::{
    AiResistanceRequest, EnvironmentPolicyRequest, ProtectionProfileRequest,
};
use crate::task_manager::TaskManager;
use shield_cli::{
    AiResistanceArg, EnvironmentPolicyArg, KeystoreTypeArg, ProtectAabArgs, ProtectionEngineArg,
    ProtectionProfileArg, XopProfileArg,
};
use std::path::PathBuf;
use tauri::Manager;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AabProtectRequest {
    #[serde(default)]
    pub(crate) runtime_ui: shield_core::RuntimeUiProtection,
    pub(crate) task_id: String,
    pub(crate) input: String,
    pub(crate) output: String,
    pub(crate) apks_output: Option<String>,
    pub(crate) certificate_id: String,
    pub(crate) runtime_cert_sha256: Option<String>,
    pub(crate) allow_upload_cert_binding: bool,
    pub(crate) play_delivery_adapter: bool,
    #[serde(default)]
    pub(crate) environment_policy: EnvironmentPolicyRequest,
    #[serde(default)]
    pub(crate) protection_profile: ProtectionProfileRequest,
    #[serde(default)]
    pub(crate) ai_resistance: AiResistanceRequest,
    #[serde(default)]
    pub(crate) xop_true_vmp_prefixes: Vec<String>,
    pub(crate) pvm2_required_methods: Option<String>,
    pub(crate) native_vmp_evidence: Option<String>,
    #[serde(default)]
    pub(crate) native_so_force_include: Vec<String>,
    pub(crate) protected_resource_manifest: Option<String>,
    pub(crate) byos_profile_id: Option<String>,
    #[serde(default)]
    pub(crate) protect_route_assets: bool,
}

pub(crate) fn check_aab(app: &tauri::AppHandle, path: String) -> Result<serde_json::Value, String> {
    let bundletool = find_bundletool_path(app)
        .ok_or_else(|| "当前安装包缺少 bundletool，无法校验 AAB".to_string())?;
    let output = shield_cli::run_check_aab(
        strip_unc_prefix(PathBuf::from(path)),
        Some(bundletool),
        None,
        None,
        "universal".into(),
        None,
        None,
        None,
    )
    .map_err(|error| format!("{error:#}"))?;
    serde_json::from_str(&output).map_err(|error| format!("解析 AAB 检查结果失败：{error}"))
}

pub(crate) async fn execute_protect_aab(
    window: tauri::Window,
    request: AabProtectRequest,
    certificate: CertificateRecord,
    resource_byos: Option<crate::byos::SavedProfile>,
    task_manager: TaskManager,
) -> Result<(), ExecutionFailure> {
    let cancel = task_manager.protection_cancel(&request.task_id)?;
    let app = window.app_handle().clone();
    let bundletool = find_bundletool_path(&app)
        .ok_or_else(|| ExecutionFailure::from("当前安装包缺少 bundletool".to_string()))?;
    let aapt2 = find_aapt2_path(&app)
        .ok_or_else(|| ExecutionFailure::from("当前安装包缺少 aapt2".to_string()))?;
    let apktool = find_apktool_path(&app)
        .ok_or_else(|| ExecutionFailure::from("当前安装包缺少 apktool".to_string()))?;
    let mut resources = find_resources_path(&app)
        .ok_or_else(|| ExecutionFailure::from("当前安装包缺少 Android 运行时资源".to_string()))?;
    if resource_byos.is_some() {
        resources = resources.with_file_name("resources-byos.zip");
        if !resources.is_file() {
            return Err(ExecutionFailure::from(
                "缺少设备批准 BYOS 运行时资源".to_string(),
            ));
        }
    }
    let apksigner = find_apksigner_path(&app)
        .ok_or_else(|| ExecutionFailure::from("当前安装包缺少 apksigner".to_string()))?;
    let ui_packer = find_xop_pvm2_packer_path(&app);
    let pvm2 =
        if request.xop_true_vmp_prefixes.is_empty() && request.pvm2_required_methods.is_none() {
            None
        } else {
            Some(find_xop_pvm2_packer_path(&app).ok_or_else(|| {
                ExecutionFailure::from("当前安装包缺少内置 Xop PVM2 Packer".to_string())
            })?)
        };
    let task_id = request.task_id.clone();
    let task_window = window.clone();
    let progress_manager = task_manager.clone();

    let result = tokio::task::spawn_blocking(move || {
        let key_password =
            (!certificate.key_password.is_empty()).then_some(certificate.key_password);
        let args = ProtectAabArgs {
            protected_resource_manifest: request
                .protected_resource_manifest
                .map(PathBuf::from)
                .map(strip_unc_prefix),
            byos_endpoint: resource_byos
                .as_ref()
                .map(|item| item.profile.endpoint.clone()),
            byos_api_key: resource_byos.map(|item| item.api_key),
            runtime_ui: shield_cli::RuntimeUiArgs::from_options(request.runtime_ui, ui_packer),
            input: strip_unc_prefix(PathBuf::from(request.input)),
            output: strip_unc_prefix(PathBuf::from(request.output)),
            bundletool,
            aapt2,
            ks: strip_unc_prefix(PathBuf::from(certificate.keystore_path)),
            key_alias: certificate.key_alias,
            ks_pass: certificate.keystore_password,
            key_pass: key_password,
            ks_type: if certificate.ks_type.eq_ignore_ascii_case("PKCS12") {
                KeystoreTypeArg::Pkcs12
            } else {
                KeystoreTypeArg::Jks
            },
            apktool: Some(apktool),
            resources: Some(resources),
            apksigner: Some(apksigner),
            environment_policy: match request.environment_policy {
                EnvironmentPolicyRequest::Compatible => EnvironmentPolicyArg::Compatible,
                EnvironmentPolicyRequest::Strict => EnvironmentPolicyArg::Strict,
            },
            profile: match request.protection_profile {
                ProtectionProfileRequest::Compat => ProtectionProfileArg::Compat,
                ProtectionProfileRequest::Balanced => ProtectionProfileArg::Balanced,
                ProtectionProfileRequest::Strict => ProtectionProfileArg::Strict,
            },
            ai_resistance: match request.ai_resistance {
                AiResistanceRequest::Off => AiResistanceArg::Off,
                AiResistanceRequest::Balanced => AiResistanceArg::Balanced,
                AiResistanceRequest::High => AiResistanceArg::High,
            },
            runtime_cert_sha256: request
                .runtime_cert_sha256
                .filter(|value| !value.trim().is_empty()),
            allow_upload_cert_binding: request.allow_upload_cert_binding,
            play_delivery_adapter: request.play_delivery_adapter,
            engine: ProtectionEngineArg::Mocika,
            xop_packer: None,
            xop_pvm2_packer: pvm2,
            xop_true_vmp_prefix: request.xop_true_vmp_prefixes,
            pvm2_required_methods: request
                .pvm2_required_methods
                .map(PathBuf::from)
                .map(strip_unc_prefix),
            native_vmp_evidence: request
                .native_vmp_evidence
                .map(PathBuf::from)
                .map(strip_unc_prefix),
            native_so_force_include: request.native_so_force_include,
            large_heap: None,
            protect_route_assets: request.protect_route_assets,
            xop_shell_dir: None,
            xop_profile: XopProfileArg::Industry,
            xop_no_protect_so: false,
            xop_encrypt_assets: false,
            xop_enable_res_protect: false,
            xop_detect_proxy: false,
            xop_rasp_action: 2,
            exclude_abis: Vec::new(),
            apks_output: request.apks_output.map(PathBuf::from).map(strip_unc_prefix),
            install_apks: false,
            device_spec: None,
            device_id: None,
            smoke_package: None,
            json: false,
        };
        let callback_manager = progress_manager.clone();
        let callback_window = task_window.clone();
        let callback_task = task_id.clone();
        shield_cli::run_protect_aab_with_control(
            args,
            move |step, message| {
                if step == "BuildApks" {
                    let _ = callback_manager.protected(&callback_task, true);
                }
                let _ = callback_manager.progress(&callback_window, &callback_task, step, message);
            },
            cancel,
        )
        .map_err(|error| {
            if matches!(
                error.downcast_ref::<shield_core::ShieldError>(),
                Some(shield_core::ShieldError::Cancelled)
            ) {
                ExecutionFailure::cancelled()
            } else {
                ExecutionFailure::from_source(format!("{error:#}"), error.as_ref())
            }
        })?;
        task_manager
            .protected(&task_id, true)
            .map_err(ExecutionFailure::from)
    })
    .await
    .unwrap_or_else(|error| Err(ExecutionFailure::from(format!("后台任务执行失败: {error}"))));
    result
}
