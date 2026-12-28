//! 任务终态的单次计数和诊断捕获；界面错误保持原文，仅安全结构进入报告。
use crate::app_config::AppConfigState;
use crate::cert_service::CertificateOutcome;
use crate::error_report::{now_seconds, ErrorReportState};
use crate::failure_diagnostic::{ExecutionFailure, FailureContext, SafeReport};
use crate::task_manager::{TaskKind, TaskManager, TaskStatus};
use crate::telemetry::{self, TelemetryEvent};
use tauri::{Emitter, Manager};

pub(crate) fn finish_task(
    window: &tauri::Window,
    manager: &TaskManager,
    config: &AppConfigState,
    task_id: &str,
    auto_sign: bool,
    result: Result<(), ExecutionFailure>,
) -> Result<TaskStatus, String> {
    let task = manager
        .snapshot(task_id)?
        .ok_or_else(|| "未找到任务状态".to_string())?;
    let status = match &result {
        Ok(()) => TaskStatus::Succeeded,
        Err(error) if error.cancelled => TaskStatus::Cancelled,
        Err(_) => TaskStatus::Failed,
    };
    if manager.finish(
        window,
        task_id,
        status,
        result.as_ref().err().map(|error| error.message.clone()),
        result
            .as_ref()
            .err()
            .and_then(|error| error.pvm2_failure.clone()),
        result.as_ref().err().and_then(history_failure_code),
    )? {
        window
            .state::<crate::application_sharing::SharingState>()
            .finish(
                window.app_handle().clone(),
                config,
                task_id,
                task.kind,
                status,
                task.protect_succeeded,
            );
        let protected =
            task.kind == TaskKind::Protect && (task.protect_succeeded || result.is_ok());
        if protected {
            telemetry::record_event(config, TelemetryEvent::ProtectSucceeded);
        }
        if result.is_ok() && (task.kind == TaskKind::Sign || task.signing_started) {
            telemetry::record_event(config, TelemetryEvent::SignSucceeded);
        }
        if let Err(error) = &result {
            if is_executed_failure(error) && matches!(task.kind, TaskKind::Protect | TaskKind::Sign)
            {
                let (stage, context) = if task.kind == TaskKind::Protect {
                    (
                        telemetry::protect_failure_stage(&task.current_step, task.signing_started),
                        FailureContext::protect(
                            &task.current_step,
                            task.signing_started,
                            auto_sign,
                        ),
                    )
                } else {
                    (
                        telemetry::sign_failure_stage(&task.current_step),
                        FailureContext::sign(&task.current_step),
                    )
                };
                telemetry::record_failure(config, stage);
                capture_failure(window.app_handle(), config, context, error);
            }
        }
        telemetry::schedule_sync(window.app_handle().clone());
    }
    match result {
        Err(error) if !error.cancelled => Err(error.message),
        _ => Ok(status),
    }
}

pub(crate) fn capture_failure(
    app: &tauri::AppHandle,
    config: &AppConfigState,
    context: FailureContext,
    error: &ExecutionFailure,
) {
    if !is_executed_failure(error) {
        return;
    }
    telemetry::record_reason(config, context, error.diagnostic);
    let report = SafeReport::new(context, error.diagnostic, now_seconds());
    if let Ok(preview) = app
        .state::<ErrorReportState>()
        .capture(report, error.diagnostic.code.should_prompt())
    {
        let _ = app.emit("failure-diagnostic", preview);
    }
}

pub(crate) fn certificate_result<T>(
    app: &tauri::AppHandle,
    result: Result<T, ExecutionFailure>,
) -> Result<T, String> {
    if let Err(error) = &result {
        if is_executed_failure(error) {
            capture_failure(
                app,
                &app.state::<AppConfigState>(),
                FailureContext::certificate(),
                error,
            );
            telemetry::schedule_sync(app.clone());
        }
    }
    result.map_err(|error| error.message)
}

fn history_failure_code(error: &ExecutionFailure) -> Option<shield_core::diagnostic::FailureCode> {
    // 取消时诊断码只是占位值，保留历史里的实际中断阶段。
    (!error.cancelled).then_some(error.diagnostic.code)
}

fn is_executed_failure(error: &ExecutionFailure) -> bool {
    error.executed && !error.cancelled
}

pub(crate) fn certificate_outcome<T>(
    app: &tauri::AppHandle,
    result: Result<CertificateOutcome<T>, ExecutionFailure>,
) -> Result<T, String> {
    match result {
        Ok(outcome) => {
            if let Some(diagnostic) = outcome.diagnostic {
                let failure = ExecutionFailure::diagnosed("证书校验失败".to_string(), diagnostic);
                capture_failure(
                    app,
                    &app.state::<AppConfigState>(),
                    FailureContext::certificate(),
                    &failure,
                );
                telemetry::schedule_sync(app.clone());
            }
            Ok(outcome.value)
        }
        Err(error) => certificate_result(app, Err(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::{history_failure_code, is_executed_failure};
    use crate::failure_diagnostic::ExecutionFailure;
    use shield_core::diagnostic::{Diagnostic, FailureCode};

    #[test]
    fn 取消不写入失败码但保留预检和运行失败() {
        let cancelled = ExecutionFailure::from_shield(shield_core::ShieldError::Cancelled);
        let preflight = ExecutionFailure::preflight(
            "ABI 不支持".into(),
            Diagnostic::new(FailureCode::UnsupportedAbi),
        );
        let runtime = ExecutionFailure::from("执行失败".to_string());
        assert_eq!(history_failure_code(&cancelled), None);
        assert_eq!(history_failure_code(&ExecutionFailure::cancelled()), None);
        assert_eq!(
            history_failure_code(&preflight),
            Some(FailureCode::UnsupportedAbi)
        );
        assert_eq!(
            history_failure_code(&runtime),
            Some(runtime.diagnostic.code)
        );
    }

    #[test]
    fn 只有实际执行失败才进入统计与报告通道() {
        let preflight = ExecutionFailure::preflight(
            "APK 预检未通过".to_string(),
            Diagnostic::new(FailureCode::UnsupportedAbi),
        );
        let runtime = ExecutionFailure::from("发送进度事件失败".to_string());
        let cancelled = ExecutionFailure::from_shield(shield_core::ShieldError::Cancelled);

        assert!(!is_executed_failure(&preflight));
        assert!(is_executed_failure(&runtime));
        assert!(!is_executed_failure(&cancelled));
    }
}
