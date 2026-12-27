//! 使用独立的项目记录保存可复用配置，不保存口令、授权材料或任务日志。
use crate::{
    cert_store::CertificateStoreState,
    task_manager::{TaskKind, TaskSnapshot, TaskStatus},
};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use shield_core::batch;
use std::{
    fs,
    path::{Path, PathBuf},
};
use tauri::State;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Channel {
    project: String,
    channel: String,
    input: String,
    directory: String,
    certificate: String,
    profile: String,
    prefixes: String,
    runtime_cert: String,
    local_bundle: bool,
    delivery: bool,
    byos: String,
    identity: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Job {
    id: String,
    config: Channel,
    output: String,
    digest: String,
    credential: String,
    status: String,
    parent: Option<String>,
    #[serde(default)]
    roots: Vec<PathBuf>,
    #[serde(default)]
    bytes: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Workspace {
    projects: Vec<Channel>,
    jobs: Vec<Job>,
}

#[tauri::command]
pub(crate) async fn scan_batch(
    paths: Vec<PathBuf>,
    recursive: bool,
) -> Result<batch::Scan, String> {
    tokio::task::spawn_blocking(move || {
        batch::scan(&paths, recursive).map_err(|e| format!("{e:#}"))
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub(crate) async fn allocate_batch(
    roots: Vec<PathBuf>,
    directory: PathBuf,
    bytes: u64,
) -> Result<PathBuf, String> {
    tokio::task::spawn_blocking(move || {
        batch::allocate(&roots, &directory, bytes).map_err(|e| format!("{e:#}"))
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub(crate) async fn check_batch_output(
    roots: Vec<PathBuf>,
    output: PathBuf,
    input: PathBuf,
    digest: String,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        batch::verify_destination(&roots, &output).map_err(|e| format!("{e:#}"))?;
        let size = fs::metadata(&input).map_err(|e| e.to_string())?.len();
        batch::check_space(output.parent().ok_or("缺少输出目录")?, size)
            .map_err(|e| e.to_string())?;
        batch::verify_input(&input, &digest).map_err(|e| format!("{e:#}"))
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub(crate) async fn batch_limit(largest: u64) -> Result<usize, String> {
    tokio::task::spawn_blocking(move || batch::worker_limit(largest))
        .await
        .map_err(|e| e.to_string())
}
#[tauri::command]
pub(crate) async fn batch_report(
    roots: Vec<PathBuf>,
    directory: PathBuf,
    mut rows: Vec<batch::ReportRow>,
    store: State<'_, CertificateStoreState>,
) -> Result<(), String> {
    let conn = store.open()?;
    tokio::task::spawn_blocking(move || {
        for row in &mut rows {
            let summary: Option<String> = conn
                .query_row(
                    "SELECT summary FROM workflow_history WHERE id=?1",
                    [&row.job_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some(raw) = summary {
                let v: Value = serde_json::from_str(&raw).map_err(|_| "历史记录损坏")?;
                row.elapsed_ms = v["elapsed"].as_u64();
                row.output_bytes = v["after"].as_u64();
                row.signed = v["signed"].as_bool();
                row.stage = v["reason"]
                    .as_str()
                    .or_else(|| v["step"].as_str())
                    .map(str::to_owned);
            }
        }
        batch::report(&roots, &directory, &rows, true, true).map_err(|e| format!("{e:#}"))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub(crate) async fn load_workspace(
    store: State<'_, CertificateStoreState>,
) -> Result<Workspace, String> {
    read_workspace(&store.open()?)
}

fn read_workspace(conn: &rusqlite::Connection) -> Result<Workspace, String> {
    let data: Option<String> = conn
        .query_row(
            "SELECT value FROM app_state WHERE key='workflow_v1'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some(data) = data else {
        return Ok(Workspace::default());
    };
    let mut workspace: Workspace =
        serde_json::from_str(&data).map_err(|_| "项目记录损坏，已停止写入")?;
    let mut states = conn
        .prepare("SELECT id,status FROM workflow_progress")
        .map_err(|e| e.to_string())?;
    let progress = states
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .and_then(|rows| rows.collect::<rusqlite::Result<std::collections::HashMap<_, _>>>())
        .map_err(|e| e.to_string())?;
    for job in &mut workspace.jobs {
        if let Some(status) = progress.get(&job.id) {
            job.status.clone_from(status);
        }
    }
    // 终态历史可能已提交，而前端还没来得及更新队列。
    for job in workspace.jobs.iter_mut().filter(|j| j.status == "running") {
        let summary: Option<String> = conn
            .query_row(
                "SELECT summary FROM workflow_history WHERE id=?1",
                [&job.id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(row) = summary {
            let row: Value = serde_json::from_str(&row).map_err(|_| "任务历史损坏")?;
            if let Some(status @ ("succeeded" | "cancelled" | "failed")) = row["status"].as_str() {
                job.status = status.to_string();
            }
        }
    }
    Ok(workspace)
}

#[tauri::command]
pub(crate) async fn save_workspace(
    store: State<'_, CertificateStoreState>,
    data: Workspace,
) -> Result<(), String> {
    let json = serde_json::to_string(&data).map_err(|e| e.to_string())?;
    if json.len() > 8 << 20 {
        return Err("项目和等待队列超过 8 MiB".into());
    }
    let mut conn = store.open()?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute("INSERT INTO app_state(key,value) VALUES('workflow_v1',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[json]).map_err(|e|e.to_string())?;
    // 全量快照已经带有最新状态，同一事务内重置增量，历史表独立保留。
    tx.execute("DELETE FROM workflow_progress", [])
        .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())
}

fn transition(
    conn: &rusqlite::Connection,
    id: &str,
    previous: &str,
    status: &str,
) -> Result<(), String> {
    if !matches!(
        (previous, status),
        ("queued", "running" | "cancelled") | ("running", "failed" | "succeeded" | "cancelled")
    ) {
        return Err("无效的队列状态变更".into());
    }
    // 只允许已入队的任务发生一次合法迁移，旧数据库没有增量时回退到原始快照。
    let changed = conn
        .execute(
            "INSERT INTO workflow_progress(id,status)
        SELECT ?1,?2 WHERE coalesce(
          (SELECT status FROM workflow_progress WHERE id=?1),
          (SELECT json_extract(j.value,'$.status') FROM app_state s,json_each(s.value,'$.jobs') j
           WHERE s.key='workflow_v1' AND json_extract(j.value,'$.id')=?1)
        )=?3 ON CONFLICT(id) DO UPDATE SET status=excluded.status",
            params![id, status, previous],
        )
        .map_err(|e| e.to_string())?;
    if changed != 1 {
        return Err("任务状态已变化，请重新加载工作台".into());
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn set_job_status(
    store: State<'_, CertificateStoreState>,
    id: String,
    previous: String,
    status: String,
) -> Result<(), String> {
    transition(&store.open()?, &id, &previous, &status)
}

#[tauri::command]
pub(crate) async fn inspect_artifact(path: String) -> Result<Value, String> {
    tokio::task::spawn_blocking(move || {
        shield_core::artifact_inspect::inspect(Path::new(&path)).map_err(|e| format!("{e:#}"))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub(crate) async fn credential_stamp(
    store: State<'_, CertificateStoreState>,
    id: String,
    byos: String,
) -> Result<String, String> {
    let cert = store.get_certificate(&id)?.ok_or("找不到签名证书")?;
    let revision = if byos.is_empty() {
        String::new()
    } else {
        crate::byos::load(&store, &byos)?;
        store
            .open()?
            .query_row(
                "SELECT value FROM app_state WHERE key=?1",
                [format!("byos_profile:{byos}")],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| e.to_string())?
    };
    tokio::task::spawn_blocking(move || {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        let mut f = fs::File::open(cert.keystore_path).map_err(|_| "无法读取证书")?;
        std::io::copy(&mut f, &mut hash).map_err(|_| "证书读取中断")?;
        hash.update(cert.updated_at.to_le_bytes());
        hash.update(cert.key_alias);
        hash.update(revision);
        Ok(format!("{:x}", hash.finalize()))
    })
    .await
    .map_err(|e| e.to_string())?
}

pub(crate) fn record(
    store: &CertificateStoreState,
    task: &TaskSnapshot,
    failure_code: Option<shield_core::diagnostic::FailureCode>,
) -> Result<(), String> {
    if !matches!(
        task.kind,
        TaskKind::Protect | TaskKind::IosProtect | TaskKind::Sign
    ) {
        return Ok(());
    }
    let mut stages = std::collections::BTreeMap::<String, u64>::new();
    let mut previous = task.started_at_ms;
    let mut name = "prepare";
    for log in &task.logs {
        *stages.entry(name.to_owned()).or_default() += log.timestamp_ms.saturating_sub(previous);
        name = &log.step;
        previous = log.timestamp_ms;
    }
    *stages.entry(name.to_owned()).or_default() += task
        .finished_at_ms
        .unwrap_or(previous)
        .saturating_sub(previous);
    let conn = store.open()?;
    let config = if task.task_id.starts_with("batch-") {
        conn.query_row("SELECT json_extract(j.value,'$.config') FROM app_state s,json_each(s.value,'$.jobs') j WHERE s.key='workflow_v1' AND json_extract(j.value,'$.id')=?1",
            [&task.task_id],|r|r.get::<_,String>(0)).optional().map_err(|e|e.to_string())?.and_then(|s|serde_json::from_str::<Channel>(&s).ok())
    } else {
        None
    };
    // 留存完成时的数值快照。导出时不再读取可能被覆盖的产物。
    let artifact = if task.status == TaskStatus::Succeeded && task.kind != TaskKind::IosProtect {
        shield_core::artifact_inspect::inspect(Path::new(&task.output_path)).ok().map(|v|{
            let libs = v["libraries"].as_array().map_or(&[][..],Vec::as_slice);
            json!({"sha256":v["sha256"],"metrics":v["metrics"],"resources":v["resources"],"dex":v["dex"],
                "skip_reasons":v["skip_reasons"],"abi_issues":libs.iter().filter(|l|l["abi_mismatch"]==true).count(),
                "libraries":libs.len(),"elf_issues":libs.iter().filter(|l|l["elf_16k"]==false).count(),
                "zip_issues":libs.iter().filter(|l|l["zip_16k"]==false).count(),
                "unresolved":libs.iter().filter(|l|l["unresolved"].as_array().is_some_and(|a|!a.is_empty())).count()})
        })
    } else {
        None
    };
    let summary = json!({"id":task.task_id,"kind":task.kind,"status":task.status,"step":task.current_step,
        "input":task.input_path,"output":task.output_path,"started":task.started_at_ms,
        "elapsed":task.finished_at_ms.unwrap_or(previous).saturating_sub(task.started_at_ms),
        "identity":config.as_ref().map(|c|&c.identity),
        "profile":config.as_ref().map(|c|&c.profile),
        "project":config.as_ref().map(|c|&c.project),"channel":config.as_ref().map(|c|&c.channel),
        "artifact":artifact,"failure":task.pvm2_failure,"reason":failure_code,"signed": task.status==TaskStatus::Succeeded && (task.signing_started || task.kind==TaskKind::Sign || config.is_some()),
        "stages":stages,"before":file_size(&task.input_path),
        "after":if task.status==TaskStatus::Succeeded{file_size(&task.output_path)}else{None}});
    conn.execute("INSERT INTO workflow_history(id,started,summary) VALUES(?1,?2,?3) ON CONFLICT(id) DO NOTHING",
        params![task.task_id,task.started_at_ms as i64,summary.to_string()]).map_err(|e|e.to_string())?;
    Ok(())
}

fn file_size(path: &str) -> Option<u64> {
    fs::metadata(path)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len())
}

#[tauri::command]
pub(crate) async fn history_page(
    store: State<'_, CertificateStoreState>,
    offset: u32,
    filter: Option<String>,
) -> Result<Vec<Value>, String> {
    let conn = store.open()?;
    let filter = filter.unwrap_or_default();
    tokio::task::spawn_blocking(move || history_rows(&conn, offset, filter.trim()))
        .await
        .map_err(|e| e.to_string())?
}

fn history_rows(
    conn: &rusqlite::Connection,
    offset: u32,
    filter: &str,
) -> Result<Vec<Value>, String> {
    let mut stmt=conn.prepare("SELECT summary FROM workflow_history WHERE ?2='' OR instr(lower(
        coalesce(json_extract(summary,'$.project'),'')||' '||coalesce(json_extract(summary,'$.channel'),'')||' '||
        coalesce(json_extract(summary,'$.identity'),'')||' '||coalesce(json_extract(summary,'$.input'),'')||' '||
        coalesce(json_extract(summary,'$.output'),'')),lower(?2))>0 ORDER BY started DESC,id LIMIT 51 OFFSET ?1")
        .map_err(|e|e.to_string())?;
    let rows = stmt
        .query_map(params![offset, filter], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    rows.map(|r| serde_json::from_str(&r.map_err(|e| e.to_string())?).map_err(|e| e.to_string()))
        .collect()
}

#[tauri::command]
pub(crate) async fn verify_aab_signature(path: String) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || {
        let p = Path::new(&path);
        if !p.extension().is_some_and(|s| s.eq_ignore_ascii_case("aab")) {
            return Err("不支持的签名格式".to_owned());
        }
        let output = shield_core::utils::no_window_command("jarsigner")
            .args(["-J-Duser.language=en", "-verify", "-verbose:summary"])
            .arg(p)
            .output()
            .map_err(|e| e.to_string())?;
        let result = String::from_utf8_lossy(&output.stdout);
        Ok(output.status.success()
            && !result.contains("unsigned entries")
            && result.lines().any(|l| l.trim() == "jar verified."))
    })
    .await
    .map_err(|e| e.to_string())?
}

fn comparison(rows: &[Value], html: bool) -> Result<String, String> {
    let safe: Vec<_> = rows
        .iter()
        .map(|v| {
            let mut item = json!({});
            for key in [
                "kind", "status", "started", "step", "elapsed", "stages", "before", "after",
                "artifact", "failure", "reason", "signed", "profile",
            ] {
                item[key] = v[key].clone();
            }
            item
        })
        .collect();
    let json = serde_json::to_string_pretty(&safe).map_err(|e| e.to_string())?;
    if !html {
        return Ok(json);
    }
    let escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let mut output = String::from(
        r#"<!doctype html><html lang="zh"><meta charset="utf-8"><title>Shellsmith · 结果对比</title><style>body{font:16px system-ui;margin:5%;color:#183449}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ccc;padding:12px;text-align:left;overflow-wrap:anywhere}pre{white-space:pre-wrap}</style><h1>Shellsmith · 结果对比</h1><p>范围或测量环境不同的任务不可直接比较。缺失值显示横线。</p><table><tr><th>指标</th><th>基线</th><th>对照</th></tr>"#,
    );
    for (name, key) in [
        ("状态", "/status"),
        ("失败原因", "/reason"),
        ("耗时 ms", "/elapsed"),
        ("输入 B", "/before"),
        ("输出 B", "/after"),
        ("方法覆盖率 %", "/artifact/metrics/method_coverage_percent"),
        (
            "指令覆盖率 %",
            "/artifact/metrics/instruction_coverage_percent",
        ),
        ("跳过方法", "/artifact/metrics/skipped_methods"),
        ("跳过原因", "/artifact/skip_reasons"),
        ("架构不符", "/artifact/abi_issues"),
        ("动态库", "/artifact/libraries"),
        ("资源", "/artifact/resources"),
        ("签名流程完成", "/signed"),
    ] {
        output.push_str(&format!("<tr><th>{name}</th>"));
        for item in &safe {
            let cell = item
                .pointer(key)
                .filter(|v| !v.is_null())
                .map_or_else(|| "—".into(), Value::to_string);
            output.push_str(&format!("<td>{}</td>", escape(&cell)));
        }
        output.push_str("</tr>");
    }
    Ok(format!(
        "{output}</table><h2>详细指标</h2><pre>{}</pre></html>",
        escape(&json)
    ))
}

#[tauri::command]
pub(crate) async fn export_comparison(
    app: tauri::AppHandle,
    store: State<'_, CertificateStoreState>,
    ids: [String; 2],
    html: bool,
) -> Result<bool, String> {
    use tauri_plugin_dialog::DialogExt;
    if ids[0] == ids[1] {
        return Err("请选择两次不同的任务".into());
    }
    let contents = {
        let conn = store.open()?;
        let mut rows = vec![];
        for id in ids {
            let row: String = conn
                .query_row(
                    "SELECT summary FROM workflow_history WHERE id=?1",
                    [id],
                    |r| r.get(0),
                )
                .map_err(|_| "未找到任务")?;
            rows.push(serde_json::from_str(&row).map_err(|_| "记录损坏")?);
        }
        comparison(&rows, html)?
    };
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let ext = if html { "html" } else { "json" };
        let Some(path) = app
            .dialog()
            .file()
            .add_filter(ext, &[ext])
            .set_file_name(format!("Shellsmith.{ext}"))
            .blocking_save_file()
        else {
            return Ok(false);
        };
        let path = path.into_path().map_err(|e| e.to_string())?;
        if !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case(ext))
        {
            return Err("扩展名不匹配".into());
        }
        let mut file = tempfile::NamedTempFile::new_in(path.parent().ok_or("无效目录")?)
            .map_err(|e| e.to_string())?;
        file.write_all(contents.as_bytes())
            .map_err(|e| e.to_string())?;
        file.persist_noclobber(path)
            .map_err(|e| format!("导出失败，请指定新文件名 {e}"))?;
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn 重启后已写入历史的任务不会重新执行() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE workflow_progress(id TEXT PRIMARY KEY,status TEXT);CREATE TABLE app_state(key TEXT PRIMARY KEY,value TEXT);CREATE TABLE workflow_history(id TEXT PRIMARY KEY,summary TEXT);").unwrap();
        let config = json!({"project":"demo","channel":"test","input":"a.apk","directory":"out","certificate":"id","profile":"compat","prefixes":"","runtime_cert":"","local_bundle":false,"delivery":false,"byos":"","identity":"dev.demo"});
        let data = json!({"projects":[config],"jobs":[{"id":"a","config":config,"output":"out/a.apk","digest":"d","credential":"r","status":"running","parent":null}]});
        conn.execute(
            "INSERT INTO app_state VALUES ('workflow_v1',?1)",
            [data.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO workflow_history VALUES ('a',?1)",
            [json!({"status":"succeeded"}).to_string()],
        )
        .unwrap();
        assert_eq!(read_workspace(&conn).unwrap().jobs[0].status, "succeeded");
        assert!(transition(&conn, "unknown", "queued", "running").is_err());
        let mut data = data;
        data["jobs"][0]["id"] = "b".into();
        data["jobs"][0]["status"] = "queued".into();
        conn.execute("UPDATE app_state SET value=?1", [data.to_string()])
            .unwrap();
        transition(&conn, "b", "queued", "running").unwrap();
        assert!(transition(&conn, "b", "queued", "running").is_err());
        assert_eq!(read_workspace(&conn).unwrap().jobs[0].status, "running");
        transition(&conn, "b", "running", "failed").unwrap();
        assert!(transition(&conn, "b", "running", "succeeded").is_err());
        assert_eq!(read_workspace(&conn).unwrap().jobs[0].status, "failed");
    }

    #[test]
    fn 大量历史可跨页按项目与渠道精确搜索() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE workflow_history(id TEXT PRIMARY KEY,started INTEGER, summary TEXT NOT NULL)").unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        for i in 0..2000 {
            let row = json!({"project":"开发","channel":format!("Demo_{}%",i),"input":"a.apk"});
            tx.execute(
                "INSERT INTO workflow_history VALUES(?1,?2,?3)",
                params![i.to_string(), i, row.to_string()],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        assert_eq!(history_rows(&conn, 1950, "开发").unwrap().len(), 50);
        let rows = history_rows(&conn, 0, "demo_10%").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["channel"], "Demo_10%");
    }

    #[test]
    fn 对比不泄漏路径且转义网页() {
        let rows = [
            json!({"input":"private","step":"</pre><script>"}),
            json!({"channel":"private"}),
        ];
        for html in [true, false] {
            let text = comparison(&rows, html).unwrap();
            assert!(!text.contains("private"));
            if html {
                assert!(!text.contains("<script>"));
            }
        }
    }
    #[test]
    fn 拒绝在项目中写入凭据() {
        let malformed = json!({"projects":[],"jobs":[],"apiKey":"private"});
        assert!(serde_json::from_value::<Workspace>(malformed).is_err());
        assert!(serde_json::from_str::<Workspace>(r#"{"projects":[],"jobs":[]}"#).is_ok());
    }
}
