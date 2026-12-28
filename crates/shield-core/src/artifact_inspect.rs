//! 只读产物检查，实际设备和渠道结论另外记录。
use crate::protection_report::{checked_archive, file_sha256, report_path, Pvm2SkipReason};
use anyhow::{ensure, Context, Result};
use goblin::elf::{program_header::PT_LOAD, Elf};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::Path,
};

const MAX_SO: u64 = 256 << 20;

#[derive(Serialize)]
struct Library {
    name: String,
    abi: &'static str,
    size: u64,
    abi_mismatch: bool,
    elf_16k: bool,
    zip_16k: Option<bool>,
    needed: Vec<String>,
    unresolved: Vec<String>,
}

fn library(name: String, bytes: &[u8], zip_16k: Option<bool>) -> Result<Library> {
    let elf = Elf::parse(bytes).context("无法解析 ELF")?;
    ensure!(
        elf.header.e_type == goblin::elf::header::ET_DYN,
        "不是动态库"
    );
    let abi = match (elf.header.e_machine, elf.is_64) {
        (183, true) => "arm64-v8a",
        (40, false) => "armeabi-v7a",
        (62, true) => "x86_64",
        (3, false) => "x86",
        (243, true) => "riscv64",
        _ => "unknown",
    };
    let mut loads = elf
        .program_headers
        .iter()
        .filter(|p| p.p_type == PT_LOAD)
        .peekable();
    ensure!(loads.peek().is_some(), "缺少可加载段");
    let mut aligned = true;
    for p in loads {
        ensure!(
            p.p_filesz <= p.p_memsz
                && p.p_offset
                    .checked_add(p.p_filesz)
                    .is_some_and(|end| end <= bytes.len() as u64),
            "ELF 段越界"
        );
        aligned &= p.p_align.is_power_of_two()
            && p.p_align >= 16384
            && p.p_offset % 16384 == p.p_vaddr % 16384;
    }
    let abi_mismatch = path_abi(&name).is_some_and(|declared| declared != abi);
    Ok(Library {
        name,
        abi_mismatch,
        abi,
        size: bytes.len() as u64,
        elf_16k: aligned,
        zip_16k,
        needed: elf.libraries.iter().map(|n| n.to_string()).collect(),
        unresolved: vec![],
    })
}
fn path_abi(name: &str) -> Option<&str> {
    let parent = name.rsplit('/').nth(1)?;
    matches!(
        parent,
        "arm64-v8a" | "armeabi-v7a" | "x86_64" | "x86" | "riscv64"
    )
    .then_some(parent)
}

fn resolve(libs: &mut [Library]) {
    let names: BTreeSet<_> = libs
        .iter()
        .filter(|l| !l.abi_mismatch && l.abi != "unknown")
        .map(|l| (l.abi, l.name.rsplit('/').next().unwrap().to_owned()))
        .collect();
    for lib in libs {
        for dep in &lib.needed {
            if !matches!(
                dep.as_str(),
                "libc.so"
                    | "liblog.so"
                    | "libm.so"
                    | "libz.so"
                    | "libdl.so"
                    | "libandroid.so"
                    | "libGLESv2.so"
                    | "libGLESv3.so"
                    | "libEGL.so"
                    | "libOpenSLES.so"
                    | "libjnigraphics.so"
                    | "libvulkan.so"
                    | "libmediandk.so"
                    | "libaaudio.so"
            ) && !names.contains(&(lib.abi, dep.clone()))
            {
                lib.unresolved.push(dep.clone());
            }
        }
    }
}

fn frameworks(name: &str, found: &mut BTreeSet<&'static str>) {
    for (suffix, label) in [
        ("/libflutter.so", "Flutter"),
        ("/libreactnative.so", "React Native"),
        ("/libreactnativejni.so", "React Native"),
        ("/libunity.so", "Unity"),
        ("/libweexcore.so", "Weex"),
        ("/libil2cpp.so", "Unity"),
        ("/libUE4.so", "Unreal Engine"),
        ("/libUnreal.so", "Unreal Engine"),
        ("/libmonodroid.so", "Xamarin / .NET"),
        ("/libgodot_android.so", "Godot"),
        ("assets/www/cordova.js", "Cordova"),
        ("assets/capacitor.config.json", "Capacitor"),
        ("assets/flutter_assets/AssetManifest.bin", "Flutter"),
        ("assets/index.android.bundle", "React Native"),
    ] {
        if name.ends_with(suffix) {
            found.insert(label);
        }
    }
    if name.rsplit('/').next().is_some_and(|n| {
        (n.starts_with("libQt5Core") || n.starts_with("libQt6Core")) && n.ends_with(".so")
    }) {
        found.insert("Qt");
    }
    if name.contains("assets/apps/") && name.ends_with("/www/manifest.json") {
        found.insert("uni-app");
    }
}

fn metrics(path: &Path, sha: &str) -> Result<Value> {
    let report = report_path(path);
    if !report.try_exists()? {
        return Ok(Value::Null);
    }
    ensure!(
        report.symlink_metadata()?.is_file() && report.metadata()?.len() <= 64 << 20,
        "报告过大或不可读"
    );
    let data: Value = serde_json::from_reader(std::io::BufReader::new(fs::File::open(report)?))?;
    ensure!(
        data["output_sha256"].as_str() == Some(sha),
        "报告与当前产物摘要不匹配"
    );
    let mut result = json!({});
    for key in [
        "selected_methods",
        "verified_methods",
        "required_methods",
        "conversion_success_percent",
        "method_coverage_percent",
        "instruction_coverage_percent",
        "required_coverage_percent",
        "selected_instruction_bytes",
        "protected_instruction_bytes",
    ] {
        if data["metrics"][key].is_number() {
            result[key] = data["metrics"][key].clone();
        }
    }
    for (numerator, denominator, percent) in [
        (
            "verified_methods",
            "selected_methods",
            "method_coverage_percent",
        ),
        (
            "protected_instruction_bytes",
            "selected_instruction_bytes",
            "instruction_coverage_percent",
        ),
    ] {
        if let (Some(n), Some(d)) = (result[numerator].as_u64(), result[denominator].as_u64()) {
            ensure!(n <= d, "报告指标超出选中范围");
            if d == 0 {
                result.as_object_mut().unwrap().remove(percent);
            } else if let Some(value) = result[percent].as_f64() {
                ensure!(
                    (value - 100.0 * n as f64 / d as f64).abs() <= 0.011,
                    "报告覆盖率与计数不符"
                );
            }
        }
    }
    for (key, value) in result.as_object().unwrap() {
        if key.ends_with("_percent") {
            ensure!(
                value.as_f64().is_some_and(|v| (0.0..=100.0).contains(&v)),
                "报告百分比超出范围"
            );
        } else {
            ensure!(value.is_u64(), "报告数量无效");
        }
    }
    if result["required_methods"].as_u64() == Some(0) {
        result
            .as_object_mut()
            .unwrap()
            .remove("required_coverage_percent");
    }
    if let Some(rows) = data["methods"].as_array() {
        let mut reasons = BTreeMap::new();
        let mut skipped = 0;
        for m in rows.iter().filter(|m| m["transform_status"] == "skipped") {
            skipped += 1;
            let label = Pvm2SkipReason::classify(m["reason"].as_str().unwrap_or_default()).label();
            *reasons.entry(label).or_insert(0usize) += 1;
        }
        if skipped > 0 {
            result["skip_reasons"] = json!(reasons);
        }
        if !rows.is_empty() || result["selected_methods"].is_number() {
            result["skipped_methods"] = skipped.into();
        }
    }
    Ok(result)
}

// ELF 解析需要连续内存。复用同一缓冲区，按声明长度分配，额外读一次确认 EOF 和 CRC。
fn read_library(reader: &mut impl Read, size: u64, data: &mut Vec<u8>) -> Result<()> {
    ensure!(size <= MAX_SO, "动态库超出读取限制");
    let len = size as usize;
    data.clear();
    data.try_reserve_exact(len)
        .context("无法分配动态库读取缓冲区")?;
    reader.take(size).read_to_end(data)?;
    ensure!(
        data.len() == len && reader.read(&mut [0u8; 1])? == 0,
        "库长度不匹配"
    );
    Ok(())
}

pub fn inspect(path: &Path) -> Result<Value> {
    let mut data = Vec::new();
    let mut libs = vec![];
    let mut signals = BTreeSet::new();
    let mut resources = 0;
    let mut modules = BTreeMap::<String, usize>::new();
    let mut dex = 0;
    let extension = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut sha = None;
    let mut size = None;
    let mut report = Value::Null;
    if path.is_dir() || extension == "so" {
        for item in walkdir::WalkDir::new(path)
            .follow_root_links(false)
            .max_depth(8)
        {
            let item = item?;
            if !item.file_type().is_file() || !item.file_name().to_string_lossy().ends_with(".so") {
                continue;
            }
            ensure!(
                libs.len() < 1024 && item.metadata()?.len() <= MAX_SO,
                "库数量或体积超出限制"
            );
            let name = if path.is_dir() {
                item.path()
                    .strip_prefix(path)?
                    .to_string_lossy()
                    .replace('\\', "/")
            } else {
                item.file_name().to_string_lossy().into_owned()
            };
            let mut file = fs::File::open(item.path())?;
            let size = file.metadata()?.len();
            read_library(&mut file, size, &mut data)?;
            libs.push(library(name, &data, None)?);
        }
        ensure!(!libs.is_empty(), "未找到可读的 SO 文件");
    } else {
        ensure!(
            matches!(extension.as_str(), "apk" | "aab"),
            "仅支持 APK、AAB、SO 或库目录"
        );
        size = Some(path.metadata()?.len());
        let mut archive = checked_archive(path)?;
        let mut total = 0;
        for i in 0..archive.len() {
            let entry = archive.by_index_data(i)?;
            let name = entry.name()?;
            if entry.is_dir() {
                continue;
            }
            frameworks(&name, &mut signals);
            let rel = if extension == "aab" {
                let Some((module, rel)) = name.split_once('/') else {
                    continue;
                };
                if rel == "manifest/AndroidManifest.xml"
                    || rel.starts_with("assets/")
                    || rel.starts_with("dex/")
                {
                    let count = modules.entry(module.to_owned()).or_default();
                    *count += usize::from(rel.starts_with("assets/"));
                }
                rel
            } else {
                &name
            };
            if rel.starts_with("assets/") || rel.starts_with("res/") {
                resources += 1;
            }
            if rel
                .strip_prefix("dex/")
                .unwrap_or(rel)
                .starts_with("classes")
                && rel.ends_with(".dex")
            {
                dex += 1;
            }
            if rel.starts_with("lib/") && rel.ends_with(".so") {
                ensure!(
                    libs.len() < 1024 && entry.size() <= MAX_SO,
                    "库数量或体积超出限制"
                );
                total += entry.size();
                ensure!(total <= 1024u64 << 20, "库解压总量超出限制");
                let name = name.into_owned();
                let mut entry = archive.by_index(i)?;
                let aligned = if extension == "apk"
                    && entry.compression() == zip::CompressionMethod::Stored
                {
                    Some(entry.data_start().context("缺少偏移")? % 16384 == 0)
                } else {
                    None
                };
                let expected = entry.size();
                read_library(&mut entry, expected, &mut data)?;
                libs.push(library(name, &data, aligned)?);
            }
        }
        let hash = file_sha256(path)?;
        report = metrics(path, &hash)?;
        sha = Some(hash);
    }
    let reasons = report
        .as_object_mut()
        .and_then(|obj| obj.remove("skip_reasons"));
    resolve(&mut libs);
    libs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(
        json!({"sha256":sha,"bytes":size,"skip_reasons":reasons,"frameworks":signals,"libraries":libs,"resources":resources,"modules":modules,"dex":dex,"metrics":report}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn 动态库缓冲复用且拒绝截断超长和伪造体积() {
        let mut buf = vec![];
        read_library(&mut &b"abcd"[..], 4, &mut buf).unwrap();
        let capacity = buf.capacity();
        read_library(&mut &b"xy"[..], 2, &mut buf).unwrap();
        assert_eq!(buf, b"xy");
        assert_eq!(buf.capacity(), capacity);
        for declared in [1, 3, MAX_SO + 1] {
            assert!(read_library(&mut &b"xy"[..], declared, &mut buf).is_err());
        }
    }

    #[test]
    fn 按目录识别架构且兼容混合模块() {
        assert_eq!(path_abi("base/lib/x86_64/foo.so"), Some("x86_64"));
        assert_eq!(path_abi("real/foo.so"), None);
        let mut frameworks_found = BTreeSet::new();
        for path in [
            "base/assets/capacitor.config.json",
            "app/lib/arm64-v8a/libQt6Core_arm64-v8a.so",
            "base/assets/www/cordova.js",
        ] {
            frameworks(path, &mut frameworks_found);
        }
        assert_eq!(
            frameworks_found,
            BTreeSet::from(["Qt", "Cordova", "Capacitor"])
        );
    }
    #[test]
    fn 拒绝损坏库且识别混合框架() {
        assert!(library("x.so".into(), b"bad", None).is_err());
        let mut found = BTreeSet::new();
        frameworks("lib/arm64-v8a/libflutter.so", &mut found);
        frameworks("assets/index.android.bundle", &mut found);
        assert_eq!(found.len(), 2);
    }
    #[test]
    fn 报告必须绑定最终产物且只返回指标() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("app.apk");
        fs::write(
            report_path(&p),
            r#"{"output_sha256":"abc","metrics":{"verified_methods":2,"path":"secret"}}"#,
        )
        .unwrap();
        assert!(metrics(&p, "other").is_err());
        assert_eq!(metrics(&p, "abc").unwrap(), json!({"verified_methods":2}));
        let fixture = json!({"output_sha256":"abc","metrics":{"selected_methods":35,"verified_methods":28,"method_coverage_percent":80,"protected_instruction_bytes":5642,"selected_instruction_bytes":6158,"instruction_coverage_percent":91.62,"conversion_success_percent":100,"required_methods":0,"required_coverage_percent":100},
            "methods":vec![json!({"transform_status":"skipped"});7]});
        fs::write(report_path(&p), fixture.to_string()).unwrap();
        let result = metrics(&p, "abc").unwrap();
        assert_eq!(result["skipped_methods"], 7);
        assert_eq!(result["skip_reasons"].as_object().unwrap().len(), 1);
        let mut bad = fixture;
        bad["metrics"]["method_coverage_percent"] = 100.into();
        fs::write(report_path(&p), bad.to_string()).unwrap();
        assert!(metrics(&p, "abc").is_err());
        assert_eq!(result["method_coverage_percent"], 80);
        assert_eq!(result["instruction_coverage_percent"], 91.62);
        assert_eq!(result["conversion_success_percent"], 100);
        assert!(result.get("required_coverage_percent").is_none());
    }
}
