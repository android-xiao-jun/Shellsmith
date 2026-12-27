//! 桌面端和命令行共用的渠道包发现、输出隔离与并发预算。
use crate::{
    apk_inspect,
    protection_report::{checked_archive, file_sha256},
};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};
use sysinfo::{Disks, System};

pub const MAX_FILES: usize = 200;
pub const MAX_WORKERS: usize = 4;
const MIB: u64 = 1 << 20;

#[derive(Serialize, Debug)]
pub struct Package {
    pub input: PathBuf,
    pub root: PathBuf,
    pub channel: String,
    pub bytes: u64,
    pub digest: String,
    pub filename: String,
}

#[derive(Serialize, Debug)]
pub struct Scan {
    pub files: Vec<Package>,
    pub skipped: Vec<String>,
    pub roots: Vec<PathBuf>,
    pub directory: PathBuf,
    pub limit: usize,
}

fn resource_limit(cpu: usize, available: u64, largest: u64) -> usize {
    // 给 GUI、系统和签名工具预留空间。每个工作槽估算至少 1.25 GiB，按最大输入扩容。
    let cost = (1280 * MIB).max(largest.saturating_mul(8));
    let memory = available.saturating_sub(1024 * MIB) / cost;
    (cpu / 2).min(MAX_WORKERS).min(memory as usize).max(1)
}

pub fn worker_limit(largest: u64) -> usize {
    let mut system = System::new();
    system.refresh_memory();
    let cpu = std::thread::available_parallelism().map_or(1, usize::from);
    // macOS 的已用量已经包含压缩器，避免从空闲和非活跃页中重复扣除压缩器。
    #[cfg(target_os = "macos")]
    let available = system.total_memory().saturating_sub(system.used_memory());
    #[cfg(not(target_os = "macos"))]
    let available = system.available_memory();
    resource_limit(cpu, available, largest)
}

fn canonical(p: &Path) -> Result<PathBuf> {
    dunce::canonicalize(p).with_context(|| format!("无法访问 {}", p.display()))
}

fn channel(path: &Path, root: &Path) -> String {
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let parts = stem
        .split(['-', '_', '.'])
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    for s in parts.iter().rev().copied().chain(
        path.strip_prefix(root)
            .ok()
            .and_then(Path::parent)
            .into_iter()
            .flat_map(|p| p.iter().rev().filter_map(|s| s.to_str())),
    ) {
        let normalized = s.to_ascii_lowercase();
        let known = match normalized.as_str() {
            "huawei" | "华为" | "appgallery" => "Huawei",
            "xiaomi" | "小米" | "miui" => "Xiaomi",
            "honor" | "荣耀" => "Honor",
            "oppo" => "OPPO",
            "vivo" => "vivo",
            "googleplay" | "play" | "google" | "gplay" => "GooglePlay",
            "official" | "官网" => "Official",
            "yingyongbao" | "应用宝" | "yyb" => "YingYongBao",
            "samsung" | "三星" => "Samsung",
            _ => continue,
        };
        return known.to_string();
    }
    let generic = |s: &str| {
        matches!(
            s.to_ascii_lowercase().as_str(),
            "app"
                | "apk"
                | "aab"
                | "release"
                | "debug"
                | "signed"
                | "unsigned"
                | "universal"
                | "bundle"
                | "outputs"
                | "build"
        )
    };
    if let Some(s) = parts.iter().skip(1).rev().find(|s| {
        !generic(s)
            && !s
                .trim_start_matches('v')
                .chars()
                .all(|c| c.is_ascii_digit())
    }) {
        return s.to_string();
    }
    if let Ok(relative) = path.strip_prefix(root) {
        if let Some(s) = relative.parent().and_then(|p| {
            p.iter()
                .rev()
                .filter_map(|s| s.to_str())
                .find(|s| !generic(s))
        }) {
            return s.to_string();
        }
    }
    stem.into_owned()
}

fn already_protected(path: &Path, bundle: bool) -> Result<bool> {
    let mut zip = checked_archive(path)?;
    for i in 0..zip.len() {
        let entry = zip.by_index_data(i)?;
        let name = entry.name()?;
        let relative = if bundle {
            name.strip_prefix("base/").unwrap_or(&name)
        } else {
            &name
        };
        if apk_inspect::is_known_protection_marker(relative)
            || relative == "assets/protector/mocika-runtime.bin"
        {
            return Ok(true);
        }
        if relative
            == if bundle {
                "dex/classes.dex"
            } else {
                "classes.dex"
            }
        {
            let size = entry.size();
            ensure!(size <= 512 * MIB, "主 DEX 超出批量检查上限");
            let mut entry = zip.by_index(i)?;
            if apk_inspect::contains_valid_mshd_block(&mut entry, size)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn package(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("apk") || e.eq_ignore_ascii_case("aab"))
}

pub fn scan(paths: &[PathBuf], recursive: bool) -> Result<Scan> {
    ensure!(
        !paths.is_empty() && paths.len() <= MAX_FILES,
        "一次请选择 1～{MAX_FILES} 个文件或目录"
    );
    let mut roots = vec![];
    let mut candidates = vec![];
    let mut visited = 0;
    for path in paths {
        let input = canonical(path)?;
        let folder = input.is_dir();
        let root = if folder {
            input.clone()
        } else {
            input.parent().context("文件缺少父目录")?.to_owned()
        };
        if !roots.contains(&root) {
            roots.push(root.clone())
        }
        for item in walkdir::WalkDir::new(&input)
            .follow_links(false)
            .max_depth(if recursive { usize::MAX } else { 1 })
        {
            visited += 1;
            ensure!(visited <= 30000, "扫描条目超过 30000，请缩小目录范围");
            let item = item?;
            if !item.file_type().is_file() || !package(item.path()) {
                continue;
            }
            ensure!(
                candidates.len() < MAX_FILES,
                "单批最多 {MAX_FILES} 个 APK/AAB，请拆分目录"
            );
            candidates.push((item.into_path(), root.clone()));
        }
    }
    candidates.sort();
    let mut files = vec![];
    let mut skipped = vec![];
    let mut names = HashSet::new();
    let mut hashes = HashSet::new();
    let mut largest = 0;
    for (path, root) in candidates {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .context("文件名编码无效")?;
        let bundle = path.extension().unwrap().eq_ignore_ascii_case("aab");
        let ext = if bundle { "aab" } else { "apk" };
        let digest = file_sha256(&path)?;
        if !hashes.insert(digest.clone()) {
            skipped.push(format!("重复文件 · {}", path.display()));
            continue;
        }
        match already_protected(&path, bundle) {
            Ok(true) => {
                skipped.push(format!("已加固 · {}", path.display()));
                continue;
            }
            Err(e) => {
                skipped.push(format!("无法检查 · {} · {e}", path.display()));
                continue;
            }
            Ok(false) => {}
        }
        let bytes = path.metadata()?.len();
        largest = largest.max(bytes);
        let channel = channel(&path, &root);
        let mut base = stem.chars().take(48).collect::<String>();
        if !base.to_lowercase().contains(&channel.to_lowercase()) {
            let suffix = channel
                .chars()
                .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
                .take(20)
                .collect::<String>();
            if !suffix.is_empty() {
                base.push('-');
                base.push_str(&suffix);
            }
        }
        let mut filename = format!("{base}-protected.{ext}");
        let mut n = 1;
        while !names.insert(filename.to_lowercase()) {
            n += 1;
            filename = format!("{base}-{n}-protected.{ext}");
        }
        files.push(Package {
            channel,
            root,
            input: path,
            filename,
            digest,
            bytes,
        });
    }
    let root = &roots[0];
    let leaf = root
        .file_name()
        .context("请选择具体的打包目录")?
        .to_string_lossy();
    let directory = root.with_file_name(format!("{leaf}-protected"));
    Ok(Scan {
        files,
        skipped,
        roots,
        directory,
        limit: worker_limit(largest),
    })
}

fn ensure_separate(roots: &[PathBuf], out: &Path) -> Result<()> {
    for root in roots {
        let root = canonical(root)?;
        ensure!(
            root.is_dir() && !out.starts_with(&root),
            "输出目录不能位于原包目录内：{}",
            root.display()
        );
        // 大小写不敏感卷上的同一目录可能保留不同的拼写。
        for parent in out.ancestors().filter(|p| p.exists()) {
            ensure!(
                !same_file::is_same_file(&root, parent)?,
                "输出目录与原包目录重叠"
            );
        }
    }
    Ok(())
}

fn sufficient_space(available: u64, bytes: u64) -> bool {
    available > bytes.saturating_mul(2).saturating_add(256 * MIB)
}
pub fn check_space(base: &Path, bytes: u64) -> Result<()> {
    let disks = Disks::new_with_refreshed_list();
    if let Some(disk) = disks
        .list()
        .iter()
        .filter(|d| base.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().components().count())
    {
        ensure!(
            sufficient_space(disk.available_space(), bytes),
            "输出磁盘可用空间不足，请更换目录"
        );
    }
    Ok(())
}

pub fn allocate(roots: &[PathBuf], directory: &Path, bytes: u64) -> Result<PathBuf> {
    ensure!(
        !roots.is_empty() && roots.len() <= MAX_FILES,
        "缺少输入目录或目录过多"
    );
    ensure!(
        !directory
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir)),
        "输出目录不能包含 .."
    );
    let absolute = std::path::absolute(directory)?;
    let ancestor = absolute
        .ancestors()
        .find(|p| p.exists())
        .context("找不到输出目录的父目录")?;
    let base = canonical(ancestor)?;
    ensure_separate(roots, &base)?;
    check_space(&base, bytes)?;
    fs::create_dir_all(&absolute)?;
    let dir = canonical(&absolute)?;
    ensure_separate(roots, &dir)?;
    let run = tempfile::Builder::new().prefix("batch-").tempdir_in(dir)?;
    Ok(run.keep())
}

pub fn verify_destination(roots: &[PathBuf], output: &Path) -> Result<()> {
    ensure!(
        !roots.is_empty() && roots.len() <= MAX_FILES,
        "原包目录无效"
    );
    let parent = output.parent().context("缺少输出目录")?;
    let dir = canonical(parent)?;
    ensure!(
        dir == parent
            && dir
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("batch-")),
        "批次目录发生变化，请重新导入"
    );
    ensure_separate(roots, &dir)?;
    ensure!(
        !output.try_exists()? && output.symlink_metadata().is_err(),
        "输出已存在，拒绝覆盖"
    );
    Ok(())
}

pub fn verify_input(path: &Path, expected: &str) -> Result<()> {
    ensure!(
        canonical(path)? == path && file_sha256(path)? == expected,
        "原包已变化，请重新导入"
    );
    Ok(())
}

#[derive(Default, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportRow {
    pub project: String,
    pub channel: String,
    pub input: String,
    pub output: String,
    pub status: String,
    #[serde(default, skip_serializing)]
    pub job_id: String,
    #[serde(default)]
    pub elapsed_ms: Option<u64>,
    #[serde(default)]
    pub input_bytes: Option<u64>,
    #[serde(default)]
    pub output_bytes: Option<u64>,
    #[serde(default)]
    pub signed: Option<bool>,
    #[serde(default)]
    pub stage: Option<String>,
}

pub fn report(
    roots: &[PathBuf],
    dir: &Path,
    rows: &[ReportRow],
    json: bool,
    html: bool,
) -> Result<()> {
    use std::io::Write;
    ensure!(
        !rows.is_empty() && rows.len() <= MAX_FILES,
        "批次条目数量无效"
    );
    let write = |name: &str, bytes: &[u8]| -> Result<()> {
        let path = dir.join(name);
        verify_destination(roots, &path)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(bytes)?;
        tmp.persist_noclobber(path)?;
        Ok(())
    };
    if json {
        write("report.json", &serde_json::to_vec_pretty(rows)?)?;
    }
    if html {
        let mut body = String::from("<!doctype html><html lang=zh-CN><meta charset=utf-8><title>Shellsmith 渠道报告</title><style>body{font:15px system-ui;margin:5%}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:12px;border-bottom:1px solid #ccd5de;overflow-wrap:anywhere}th{background:#edf4ff}</style><h1>Shellsmith 渠道报告</h1><table><tr><th>项目<th>渠道<th>原包<th>目标文件<th>结果<th>阶段<th>耗时 ms<th>输入 B<th>输出 B<th>变化 B<th>签名完成");
        let number = |n: Option<u64>| n.map(|v| v.to_string()).unwrap_or_else(|| "—".into());
        for row in rows {
            let diff = match (row.input_bytes, row.output_bytes) {
                (Some(before), Some(after)) => {
                    format!("{:+}", i128::from(after) - i128::from(before))
                }
                _ => "—".to_owned(),
            };
            let signed = match row.signed {
                Some(true) => "是",
                Some(false) => "否",
                None => "—",
            };
            body.push_str("<tr>");
            for v in [
                row.project.as_str(),
                &row.channel,
                &row.input,
                &row.output,
                &row.status,
                row.stage.as_deref().unwrap_or("—"),
                &number(row.elapsed_ms),
                &number(row.input_bytes),
                &number(row.output_bytes),
                &diff,
                signed,
            ] {
                body.push_str("<td>");
                body.push_str(
                    &v.replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;"),
                );
            }
        }
        body.push_str("</table></html>");
        write("report.html", body.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn 资源不足自动降级且不超出硬上限() {
        assert!(!sufficient_space(500 * MIB, 200 * MIB));
        assert!(sufficient_space(1024 * MIB, 200 * MIB));
        assert!(!sufficient_space(u64::MAX, u64::MAX));
        assert_eq!(resource_limit(16, 8192 * MIB, 512 * MIB), 1);
        assert_eq!(resource_limit(16, 1024 * MIB, 1), 1);
        assert_eq!(resource_limit(8, 32 * 1024 * MIB, 1), 4);
        assert_eq!(resource_limit(8, 6 * 1024 * MIB, 400 * MIB), 1);
        assert_eq!(resource_limit(4, 16 * 1024 * MIB, 1), 2);
    }
    #[test]
    fn 输出隔离且批次不覆盖() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("release");
        fs::create_dir(&source)?;
        let roots = vec![source.clone()];
        assert!(allocate(&roots, &source.join("new"), 0).is_err());
        assert!(!source.join("new").exists());
        #[cfg(unix)]
        {
            let alias = temp.path().join("alias");
            std::os::unix::fs::symlink(&source, &alias)?;
            assert!(allocate(&roots, &alias.join("out"), 0).is_err());
        }
        let dir = temp.path().join("protected");
        let first = allocate(&roots, &dir, 0)?;
        assert_ne!(first, allocate(&roots, &dir, 0)?);
        let file = first.join("app.apk");
        verify_destination(&roots, &file)?;
        fs::write(&file, b"existing")?;
        assert!(verify_destination(&roots, &file).is_err());
        Ok(())
    }
    #[test]
    fn 混合扫描跳过重复与已加固并隔离同名文件() -> Result<()> {
        use std::io::Write;
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("release");
        fs::create_dir_all(root.join("play"))?;
        fs::create_dir_all(root.join("huawei"))?;
        for (file, entry) in [
            ("app.apk", "classes.dex"),
            ("play/app.aab", "base/dex/classes.dex"),
            ("huawei/app.apk", "classes.dex"),
            ("old.apk", "assets/protector/mocika-runtime.bin"),
        ] {
            let mut zip = zip::ZipWriter::new(fs::File::create(root.join(file))?);
            zip.start_file(entry, zip::write::SimpleFileOptions::default())?;
            zip.write_all(file.as_bytes())?;
            zip.finish()?;
        }
        fs::copy(root.join("app.apk"), root.join("copy.apk"))?;
        fs::write(root.join("bad.apk"), "invalid")?;
        let scan = scan(&[root], true)?;
        assert_eq!(scan.files.len(), 3);
        assert_eq!(scan.skipped.len(), 3);
        assert_ne!(scan.files[0].filename, scan.files[1].filename);
        let dir = allocate(&scan.roots, &scan.directory, 0)?;
        let rows = [ReportRow {
            project: "<script>".into(),
            channel: "a".into(),
            input: "app.apk".into(),
            output: "a.apk".into(),
            status: "failed".into(),
            ..Default::default()
        }];
        report(&scan.roots, &dir, &rows, true, true)?;
        assert!(fs::read_to_string(dir.join("report.html"))?.contains("&lt;script&gt;"));
        assert!(report(&scan.roots, &dir, &rows, true, true).is_err());
        Ok(())
    }
    #[test]
    fn 识别文件名与目录() {
        assert_eq!(
            channel(Path::new("app-Huawei-1.2.0.apk"), Path::new(".")),
            "Huawei"
        );
        assert_eq!(
            channel(Path::new("out/play/release/app.aab"), Path::new("out")),
            "GooglePlay"
        );
    }
}
