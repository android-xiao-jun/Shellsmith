use crate::app_config::normalize_keystore_type;
use crate::app_paths::find_apksigner_path;
use crate::cert_store::CertificateRecord;
use crate::failure_diagnostic::ExecutionFailure;
use shield_core::diagnostic::{Diagnostic, FailureCode, ToolName};
use shield_core::{
    keytool::keytool_command,
    signing::sign_with_pending_key as shield_sign_apk,
    utils::{create_temp_dir, find_keytool},
    write_password_file, KeystoreType, ShieldError, SignOptions, SigningProgressStep,
    SigningVersions,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) struct AutoSign<'a> {
    pub(crate) cancel: &'a AtomicBool,
    pub(crate) pending_key: Option<shield_core::PendingKey>,
}

pub(crate) fn execute_sign_apk(
    app: &tauri::AppHandle,
    apk_path: String,
    output_path: Option<String>,
    apksigner_path: Option<String>,
    certificate: CertificateRecord,
    auto: Option<AutoSign<'_>>,
    mut on_progress: impl FnMut(&str, &str) -> Result<(), String>,
) -> Result<(), ExecutionFailure> {
    let cancel = auto.as_ref().map(|task| task.cancel);
    let pending_key = auto.and_then(|task| task.pending_key);
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(ExecutionFailure::from_shield(ShieldError::Cancelled));
    }
    let resolved_apksigner = apksigner_path
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| find_apksigner_path(app));
    let ks_pass = certificate.keystore_password;
    let key_pass = certificate.key_password;
    let effective_key_pass = if key_pass.is_empty() {
        ks_pass.clone()
    } else {
        key_pass
    };
    let opts = SignOptions {
        apk_path: PathBuf::from(apk_path),
        output_path: output_path.filter(|s| !s.is_empty()).map(PathBuf::from),
        keystore_path: PathBuf::from(certificate.keystore_path),
        key_alias: certificate.key_alias,
        keystore_password: ks_pass,
        key_password: effective_key_pass,
        apksigner_path: resolved_apksigner,
        keystore_type: KeystoreType::parse(
            normalize_keystore_type(Some(certificate.ks_type.as_str()))
                .as_deref()
                .unwrap_or("JKS"),
        ),
        signing_versions: SigningVersions {
            v1: certificate.sign_v1,
            v2: certificate.sign_v2,
            v3: certificate.sign_v3,
            v4: certificate.sign_v4,
        },
    };
    let mut cancelled_at_commit = false;
    let result = shield_sign_apk(
        &opts,
        |step| {
            let (cancelled_at_checkpoint, progress) = signing_step_progress(step, cancel);
            if cancelled_at_checkpoint {
                cancelled_at_commit = true;
            }
            let (step, message) = progress?;
            on_progress(step, message)
        },
        pending_key,
    );
    match result {
        Ok(()) => Ok(()),
        // 只有提交检查点主动中止才算取消；迟到的取消标志不能覆盖提交或恢复失败。
        Err(error) => Err(map_signing_failure(
            error.to_string(),
            Diagnostic::from_error(&error),
            cancelled_at_commit,
        )),
    }
}

fn map_signing_failure(
    message: String,
    diagnostic: Diagnostic,
    cancelled_at_commit: bool,
) -> ExecutionFailure {
    if cancelled_at_commit {
        ExecutionFailure::from_shield(ShieldError::Cancelled)
    } else {
        ExecutionFailure::diagnosed(message, diagnostic)
    }
}

fn signing_step_progress(
    step: SigningProgressStep,
    cancel: Option<&AtomicBool>,
) -> (bool, Result<(&'static str, &'static str), String>) {
    match step {
        SigningProgressStep::Prepare => (false, Ok(("PrepareSign", "准备签名参数"))),
        SigningProgressStep::Align => (false, Ok(("AlignApk", "对齐待签名 APK"))),
        SigningProgressStep::Sign => (false, Ok(("SignApk", "调用 apksigner 执行签名"))),
        SigningProgressStep::Commit => {
            // 只在同一次读取中决定是否取消并返回错误，避免两次读取之间的竞态。
            if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                (true, Err("签名任务已取消".to_string()))
            } else {
                (false, Ok(("CommitSign", "提交签名产物")))
            }
        }
    }
}

pub(crate) fn query_keystore_aliases(
    keystore_path: String,
    ks_pass: String,
    ks_type: Option<String>,
) -> Result<Vec<String>, ExecutionFailure> {
    let ks_type_str = ks_type.as_deref().unwrap_or("JKS");
    let keytool = find_keytool().map_err(|err| {
        ExecutionFailure::diagnosed(err.to_string(), Diagnostic::new(FailureCode::ToolNotFound))
    })?;
    let pass_dir = create_temp_dir("keytool-pass-").map_err(|err| {
        ExecutionFailure::diagnosed(err.to_string(), Diagnostic::new(FailureCode::Unknown))
    })?;
    let pass_file =
        write_password_file(pass_dir.path(), "store.pass", &ks_pass).map_err(|err| {
            ExecutionFailure::diagnosed(err.to_string(), Diagnostic::new(FailureCode::Unknown))
        })?;
    let pass_file = pass_file.to_str().ok_or_else(|| {
        ExecutionFailure::preflight(
            "密码文件路径包含非法字符".to_string(),
            Diagnostic::new(FailureCode::Unknown),
        )
    })?;
    let output = keytool_command(&keytool)
        .args([
            "-list",
            "-keystore",
            &keystore_path,
            "-storetype",
            ks_type_str,
            "-storepass:file",
            pass_file,
        ])
        .output()
        .map_err(|e| {
            ExecutionFailure::diagnosed(
                format!("启动 keytool 失败，请确认 JDK 8+ 已安装: {e}"),
                Diagnostic::from_io(&e),
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ExecutionFailure::diagnosed(
            classify_keytool_error(&stderr),
            Diagnostic::from_tool_output(
                ToolName::Keytool,
                output.status.code(),
                if output.stderr.is_empty() {
                    &output.stdout
                } else {
                    &output.stderr
                },
            ),
        ));
    }

    let aliases = parse_keytool_aliases(&output.stdout).map_err(|message| {
        ExecutionFailure::diagnosed(
            message,
            Diagnostic::new(FailureCode::ToolOutputEncodingInvalid),
        )
    })?;

    if aliases.is_empty() {
        Err(ExecutionFailure::diagnosed(
            "未在 keystore 中找到任何 alias".to_string(),
            Diagnostic::new(FailureCode::KeyAliasNotFound),
        ))
    } else {
        Ok(aliases)
    }
}

fn parse_keytool_aliases(output: &[u8]) -> Result<Vec<String>, String> {
    let output = std::str::from_utf8(output).map_err(|_| {
        "keytool 输出不是有效 UTF-8，无法安全识别 Key Alias；请检查 Java 环境，不要保存乱码别名"
            .to_string()
    })?;
    let mut aliases = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.contains("PrivateKeyEntry")
            || trimmed.contains("SecretKeyEntry")
            || trimmed.contains("trustedCertEntry")
        {
            if let Some(alias) = trimmed.split(',').next() {
                let alias = alias.trim().to_string();
                if !alias.is_empty() {
                    aliases.push(alias);
                }
            }
        }
    }
    Ok(aliases)
}

fn classify_keytool_error(stderr: &str) -> String {
    let raw = stderr.trim();
    let lower = raw.to_lowercase();

    let reason = if lower.contains("password was incorrect")
        || lower.contains("password is incorrect")
        || lower.contains("tampered with, or password was incorrect")
        || raw.contains("密码不正确")
        || raw.contains("口令不正确")
        || raw.contains("密码错误")
    {
        "Keystore 密码不正确"
    } else if lower.contains("invalid keystore format")
        || lower.contains("unrecognized keystore format")
        || lower.contains("toderinputstream rejects tag type")
        || lower.contains("derinputstream.getlength")
        || raw.contains("无效的密钥库格式")
        || raw.contains("无法识别的密钥库格式")
    {
        "证书格式可能不是当前选择的 JKS/PKCS12，或文件已经损坏"
    } else if lower.contains("no such file")
        || lower.contains("cannot find")
        || lower.contains("系统找不到")
        || raw.contains("没有那个文件")
    {
        "找不到 Keystore 文件，请确认文件仍在原路径"
    } else if lower.contains("permission denied") || raw.contains("权限") {
        "没有权限读取 Keystore 文件"
    } else {
        "无法读取证书文件，请确认它是有效的 JKS 或 PKCS12 keystore"
    };

    if raw.is_empty() {
        reason.to_string()
    } else {
        format!("{reason}。keytool 输出：{raw}")
    }
}

#[cfg(test)]
mod tests {
    use super::{
        classify_keytool_error, map_signing_failure, parse_keytool_aliases, signing_step_progress,
    };
    use shield_core::diagnostic::{Diagnostic, FailureCode};
    use shield_core::SigningProgressStep;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn 提交检查点在同一次取消读取中中止() {
        let cancel = AtomicBool::new(true);
        let (cancelled, progress) =
            signing_step_progress(SigningProgressStep::Commit, Some(&cancel));
        assert!(cancelled);
        assert!(progress.is_err());

        let cancel = AtomicBool::new(false);
        let (cancelled, progress) =
            signing_step_progress(SigningProgressStep::Commit, Some(&cancel));
        assert!(!cancelled);
        assert_eq!(progress.unwrap(), ("CommitSign", "提交签名产物"));
    }

    #[test]
    fn 迟到取消不覆盖提交或恢复错误() {
        let mapped = map_signing_failure(
            "提交签名产物失败；恢复旧附件也失败。恢复副本保留在 /tmp/review-recovery".to_string(),
            Diagnostic::new(FailureCode::Unknown),
            false,
        );
        assert!(!mapped.cancelled);
        assert!(mapped.message.contains("review-recovery"));

        let mapped = map_signing_failure(
            "提交失败".to_string(),
            Diagnostic::new(FailureCode::Unknown),
            true,
        );
        assert!(mapped.cancelled);
        assert_eq!(mapped.message, "已取消");
    }

    #[test]
    fn keytool_密码错误提示更明确() {
        let message = classify_keytool_error(
            "keytool error: java.io.IOException: keystore password was incorrect",
        );
        assert!(message.starts_with("Keystore 密码不正确"));
    }

    #[test]
    fn keytool_旧版密码错误提示更明确() {
        let message = classify_keytool_error(
            "keytool error: java.io.IOException: Keystore was tampered with, or password was incorrect",
        );
        assert!(message.starts_with("Keystore 密码不正确"));
    }

    #[test]
    fn keytool_格式不匹配提示更明确() {
        let message =
            classify_keytool_error("keytool error: java.io.IOException: Invalid keystore format");
        assert!(message.starts_with("证书格式可能不是当前选择的 JKS/PKCS12"));
    }

    #[test]
    fn keytool_文件不存在提示更明确() {
        let message =
            classify_keytool_error("keytool error: java.io.FileNotFoundException: no such file");
        assert!(message.starts_with("找不到 Keystore 文件"));
    }

    #[test]
    fn keytool_未知错误保留原始输出摘要() {
        let message = classify_keytool_error("keytool error: unknown failure");
        assert!(message.starts_with("无法读取证书文件"));
        assert!(message.contains("unknown failure"));
    }

    #[test]
    fn 解析_keytool_alias_保持原有行为() {
        let output = "\
release, 2026年7月9日, PrivateKeyEntry,
trusted, 2026年7月9日, trustedCertEntry,";
        assert_eq!(
            parse_keytool_aliases(output.as_bytes()).unwrap(),
            vec!["release", "trusted"]
        );
    }

    #[test]
    fn 中文_alias_按_utf8_完整保留() {
        let output = "中文签名pos, Sep 16, 2026, PrivateKeyEntry,";
        assert_eq!(
            parse_keytool_aliases(output.as_bytes()).unwrap(),
            vec!["中文签名pos"]
        );
    }

    #[test]
    fn 非_utf8_alias_不得替换成乱码后返回() {
        let output = b"\xd6\xd0\xce\xc4pos, Sep 16, 2026, PrivateKeyEntry,";
        assert!(parse_keytool_aliases(output).unwrap_err().contains("UTF-8"));
    }
}
