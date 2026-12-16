use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{atomic::AtomicBool, Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{Emitter, Window};

const MAX_LOGS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TaskKind {
    Protect,
    IosProtect,
    Sign,
    ChannelPack,
    Update,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TaskStatus {
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct TaskLog {
    pub(crate) timestamp_ms: u64,
    pub(crate) step: String,
    pub(crate) level: &'static str,
    pub(crate) message: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct TaskSnapshot {
    #[serde(skip)]
    cancel: Arc<AtomicBool>,
    pub(crate) task_id: String,
    pub(crate) kind: TaskKind,
    pub(crate) status: TaskStatus,
    pub(crate) current_step: String,
    pub(crate) input_path: String,
    pub(crate) output_path: String,
    pub(crate) started_at_ms: u64,
    pub(crate) finished_at_ms: Option<u64>,
    pub(crate) logs: Vec<TaskLog>,
    pub(crate) error: Option<String>,
    pub(crate) pvm2_failure: Option<shield_core::protection_report::Pvm2FailureSummary>,
    #[serde(skip)]
    pub(crate) protect_succeeded: bool,
    #[serde(skip)]
    pub(crate) signing_started: bool,
}

#[derive(Clone, Default)]
pub(crate) struct TaskManager(Arc<Mutex<BTreeMap<String, TaskSnapshot>>>);

impl TaskManager {
    pub(crate) fn protection_cancel(&self, task_id: &str) -> Result<Arc<AtomicBool>, String> {
        self.snapshot(task_id)?
            .filter(|task| task.kind == TaskKind::Protect && task.status == TaskStatus::Running)
            .map(|task| task.cancel)
            .ok_or_else(|| "未找到正在执行的加固任务".into())
    }

    pub(crate) fn updating(&self) -> bool {
        self.0
            .lock()
            .map(|tasks| {
                tasks
                    .values()
                    .any(|task| task.kind == TaskKind::Update && task.status == TaskStatus::Running)
            })
            .unwrap_or(true)
    }

    pub(crate) fn begin(
        &self,
        window: &Window,
        task_id: String,
        kind: TaskKind,
        input_path: String,
        output_path: String,
        first_step: &str,
    ) -> Result<(), String> {
        let mut tasks = self.0.lock().map_err(|_| "任务状态锁已损坏".to_string())?;
        if tasks.contains_key(&task_id) {
            return Err("任务编号已使用，请重新发起任务".into());
        }
        if tasks
            .values()
            .any(|task| tasks_conflict(task.kind, task.status, kind))
        {
            return Err(
                "已有冲突任务正在执行；更新与加固、签名不能同时进行，请等待任务结束".into(),
            );
        }
        let now = now_ms();
        let snapshot = TaskSnapshot {
            cancel: Arc::default(),
            task_id: task_id.clone(),
            kind,
            status: TaskStatus::Running,
            current_step: first_step.to_string(),
            input_path,
            output_path,
            started_at_ms: now,
            finished_at_ms: None,
            logs: vec![TaskLog {
                timestamp_ms: now,
                step: first_step.to_string(),
                level: "info",
                message: "任务已开始".to_string(),
            }],
            error: None,
            pvm2_failure: None,
            protect_succeeded: false,
            signing_started: false,
        };
        tasks.insert(task_id, snapshot.clone());
        drop(tasks);
        // 状态已登记，界面事件发送失败不能留下永远运行的任务。
        let _ = emit_snapshot(window, &snapshot);
        Ok(())
    }

    pub(crate) fn progress(
        &self,
        window: &Window,
        task_id: &str,
        step: &str,
        message: impl Into<String>,
    ) -> Result<(), String> {
        let mut tasks = self.0.lock().map_err(|_| "任务状态锁已损坏".to_string())?;
        let task = tasks
            .get_mut(task_id)
            .ok_or_else(|| "未找到任务状态".to_string())?;
        if task.status != TaskStatus::Running {
            return Ok(());
        }
        task.current_step = step.to_string();
        task.logs.push(TaskLog {
            timestamp_ms: now_ms(),
            step: step.to_string(),
            level: "info",
            message: message.into(),
        });
        if task.logs.len() > MAX_LOGS {
            task.logs.drain(..task.logs.len() - MAX_LOGS);
        }
        let snapshot = task.clone();
        drop(tasks);
        // 进度已写入快照，事件投递失败不应取消正在进行的操作。
        let _ = emit_snapshot(window, &snapshot);
        Ok(())
    }

    pub(crate) fn protected(&self, task_id: &str, signing_started: bool) -> Result<(), String> {
        let mut tasks = self.0.lock().map_err(|_| "任务状态锁已损坏".to_string())?;
        let task = tasks
            .get_mut(task_id)
            .ok_or_else(|| "未找到任务状态".to_string())?;
        task.protect_succeeded = true;
        task.signing_started = signing_started;
        Ok(())
    }

    pub(crate) fn finish(
        &self,
        window: &Window,
        task_id: &str,
        status: TaskStatus,
        error: Option<String>,
        pvm2_failure: Option<shield_core::protection_report::Pvm2FailureSummary>,
    ) -> Result<bool, String> {
        let mut tasks = self.0.lock().map_err(|_| "任务状态锁已损坏".to_string())?;
        let task = tasks
            .get_mut(task_id)
            .ok_or_else(|| "未找到任务状态".to_string())?;
        let now = now_ms();
        if !transition_terminal(&mut task.status, status) {
            return Ok(false);
        }
        task.finished_at_ms = Some(now);
        task.error = error.clone();
        task.pvm2_failure = pvm2_failure;
        task.logs.push(TaskLog {
            timestamp_ms: now,
            step: task.current_step.clone(),
            level: if status == TaskStatus::Failed {
                "error"
            } else {
                "info"
            },
            message: error.unwrap_or_else(|| match status {
                TaskStatus::Succeeded => "任务已完成".to_string(),
                TaskStatus::Cancelled => "任务已取消".to_string(),
                _ => "任务已结束".to_string(),
            }),
        });
        let snapshot = task.clone();
        drop(tasks);
        // 状态已终结；界面事件失败不应跳过业务计数或再次执行任务。
        let _ = emit_snapshot(window, &snapshot);
        Ok(true)
    }

    pub(crate) fn latest(&self, kind: TaskKind) -> Result<Option<TaskSnapshot>, String> {
        let tasks = self.0.lock().map_err(|_| "任务状态锁已损坏".to_string())?;
        Ok(tasks
            .values()
            .filter(|task| task.kind == kind)
            .max_by_key(|task| task.started_at_ms)
            .cloned())
    }

    pub(crate) fn snapshot(&self, task_id: &str) -> Result<Option<TaskSnapshot>, String> {
        let tasks = self.0.lock().map_err(|_| "任务状态锁已损坏".to_string())?;
        Ok(tasks.get(task_id).cloned())
    }
}

fn tasks_conflict(active: TaskKind, status: TaskStatus, requested: TaskKind) -> bool {
    status == TaskStatus::Running
        && (active == requested || active == TaskKind::Update || requested == TaskKind::Update)
}

fn transition_terminal(current: &mut TaskStatus, next: TaskStatus) -> bool {
    if *current != TaskStatus::Running || next == TaskStatus::Running {
        return false;
    }
    *current = next;
    true
}

fn emit_snapshot(window: &Window, snapshot: &TaskSnapshot) -> Result<(), String> {
    window
        .emit("task-state", snapshot)
        .map_err(|err| format!("发送任务状态失败: {err}"))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::{TaskKind, TaskStatus};
    #[test]
    fn 更新与所有业务任务双向互斥但终态不阻塞() {
        for kind in [
            TaskKind::Protect,
            TaskKind::IosProtect,
            TaskKind::Sign,
            TaskKind::ChannelPack,
            TaskKind::Update,
        ] {
            assert!(super::tasks_conflict(
                kind,
                TaskStatus::Running,
                TaskKind::Update
            ));
            assert!(super::tasks_conflict(
                TaskKind::Update,
                TaskStatus::Running,
                kind
            ));
            for status in [
                TaskStatus::Succeeded,
                TaskStatus::Failed,
                TaskStatus::Cancelled,
            ] {
                assert!(!super::tasks_conflict(kind, status, TaskKind::Update));
            }
        }
        assert!(!super::tasks_conflict(
            TaskKind::Protect,
            TaskStatus::Running,
            TaskKind::Sign
        ));
    }

    #[test]
    fn 任务终态只接受一次() {
        let mut status = TaskStatus::Running;
        assert!(super::transition_terminal(&mut status, TaskStatus::Failed));
        assert!(!super::transition_terminal(&mut status, TaskStatus::Failed));
        assert!(!super::transition_terminal(
            &mut status,
            TaskStatus::Succeeded
        ));
        assert_eq!(status, TaskStatus::Failed);
    }

    #[test]
    fn task_kind_和状态保持稳定序列化值() {
        assert_eq!(
            serde_json::to_string(&TaskKind::Protect).unwrap(),
            "\"protect\""
        );
        assert_eq!(
            serde_json::to_string(&TaskKind::IosProtect).unwrap(),
            "\"ios_protect\""
        );
        assert_eq!(
            serde_json::to_string(&TaskKind::ChannelPack).unwrap(),
            "\"channel_pack\""
        );
        assert_eq!(
            serde_json::to_string(&TaskStatus::Succeeded).unwrap(),
            "\"succeeded\""
        );
    }
}
