use crate::protect::resource_format::is_resource_entry;
use anyhow::{Context, Result};
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use tempfile::NamedTempFile;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};

const DEFAULT_ALIGNMENT: u16 = 4;
const SHARED_LIB_ALIGNMENT: u16 = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlignmentIssue {
    pub name: String,
    pub required: u64,
    pub actual: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeLibraryPackaging {
    Preserve,
    Store,
}

fn is_native_library(name: &str) -> bool {
    name.starts_with("lib/") && name.ends_with(".so")
}

fn is_shared_object_entry(name: &str) -> bool {
    name.ends_with(".so")
}

fn required_alignment(name: &str) -> u16 {
    // zipalign -P applies page alignment to every uncompressed .so entry, including
    // encrypted/opaque copies under assets. Compression policy still only applies to lib/**.
    if is_shared_object_entry(name) {
        SHARED_LIB_ALIGNMENT
    } else {
        DEFAULT_ALIGNMENT
    }
}

fn is_directory_name(name: &str) -> bool {
    name.ends_with('/')
}

fn build_file_options<R: Read + ?Sized>(
    file: &zip::read::ZipFile<'_, R>,
    name: &str,
    native_packaging: NativeLibraryPackaging,
) -> Result<SimpleFileOptions> {
    let compression =
        if native_packaging == NativeLibraryPackaging::Store && is_native_library(name) {
            CompressionMethod::Stored
        } else {
            file.compression()
        };
    let mut options = SimpleFileOptions::default()
        .compression_method(compression)
        .last_modified_time(
            file.last_modified()
                .filter(DateTime::is_valid)
                .unwrap_or_else(DateTime::default_for_write),
        )
        .with_alignment(required_alignment(name));

    if file.compressed_size().max(file.size()) > u32::MAX as u64 {
        options = options.large_file(true);
    }

    if let Some(mode) = file.unix_mode() {
        options = options.unix_permissions(mode);
    }

    Ok(options)
}

pub fn verify_apk_alignment(path: &Path) -> Result<Vec<AlignmentIssue>> {
    Ok(inspect_layout(path, false)?.0)
}

// 对齐、SO 存储策略共用一次遍历。直接签名时额外读到每个条目末尾，保留解压和 CRC 校验。
fn inspect_layout(
    path: &Path,
    verify_contents: bool,
) -> Result<(Vec<AlignmentIssue>, Vec<String>)> {
    let mut archive = crate::protection_report::checked_archive(path)?;
    let mut issues = Vec::new();
    let mut compressed = Vec::new();
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .with_context(|| format!("读取 ZIP 条目失败: index={i}"))?;
        if file.is_dir() {
            continue;
        }
        let name = file.name()?;
        let required = u64::from(required_alignment(&name));
        let actual = file.data_start().context("ZIP 条目缺少数据偏移")? % required;
        if is_native_library(&name) && file.compression() != CompressionMethod::Stored {
            compressed.push(name.to_string());
        }
        if actual != 0 {
            issues.push(AlignmentIssue {
                name: name.into_owned(),
                required,
                actual,
            });
        }
        if verify_contents {
            let expected = file.size();
            let n = io::copy(&mut file, &mut io::sink()).context("待签名 ZIP 条目校验失败")?;
            anyhow::ensure!(n == expected, "待签名 ZIP 条目长度不符");
        }
    }
    Ok((issues, compressed))
}

pub(crate) fn prepare_signing_input(path: &Path, snapshot: &Path) -> Result<()> {
    if !verify_apk_alignment(path)?.is_empty() {
        return align_into(path, snapshot, NativeLibraryPackaging::Preserve);
    }
    // 签名程序只读取独立快照。已对齐的包无需再解压后重新压缩，快照仍须复核布局和内容。
    fs::copy(path, snapshot).context("暂存已对齐 APK 失败")?;
    anyhow::ensure!(
        inspect_layout(snapshot, true)?.0.is_empty(),
        "暂存 APK 对齐发生变化"
    );
    Ok(())
}

pub fn align_apk(path: &Path) -> Result<()> {
    align_apk_with_native_packaging(path, NativeLibraryPackaging::Preserve)
}

pub(crate) fn align_apk_with_native_packaging(
    path: &Path,
    native_packaging: NativeLibraryPackaging,
) -> Result<()> {
    align_into(path, path, native_packaging)
}

// 未对齐的输入直接生成已对齐副本。
pub(crate) fn align_into(
    path: &Path,
    destination: &Path,
    native_packaging: NativeLibraryPackaging,
) -> Result<()> {
    align_with_resources(path, destination, native_packaging, None)
}

pub(crate) fn align_with_resources(
    path: &Path,
    destination: &Path,
    native_packaging: NativeLibraryPackaging,
    original: Option<&Path>,
) -> Result<()> {
    let parent = destination.parent().context("无法确定对齐输出目录")?;
    let mut temp = NamedTempFile::new_in(parent)
        .with_context(|| format!("创建临时对齐文件失败: {}", parent.display()))?;

    rewrite_aligned(path, temp.as_file_mut(), native_packaging, original)?;
    temp.as_file_mut()
        .flush()
        .context("刷新对齐后的 APK 失败")?;
    let (issues, compressed) =
        inspect_layout(temp.path(), false).context("校验 APK 对齐结果失败")?;
    if !issues.is_empty() {
        anyhow::bail!(
            "APK 对齐结果校验失败，仍存在未对齐条目：{}",
            format_alignment_issues(&issues)
        );
    }

    if native_packaging == NativeLibraryPackaging::Store && !compressed.is_empty() {
        anyhow::bail!(
            "Native 库打包与 extractNativeLibs=false 不一致，仍存在压缩条目：{}",
            compressed
                .into_iter()
                .take(5)
                .collect::<Vec<_>>()
                .join("；")
        );
    }

    temp.persist(destination)
        .map_err(|e| e.error)
        .context("提交已验证的对齐文件失败")?;
    Ok(())
}

fn format_alignment_issues(issues: &[AlignmentIssue]) -> String {
    let mut parts = issues
        .iter()
        .take(5)
        .map(|issue| {
            format!(
                "{} 需要 {} 字节对齐，当前偏移余数 {}",
                issue.name, issue.required, issue.actual
            )
        })
        .collect::<Vec<_>>();

    if issues.len() > 5 {
        parts.push(format!("另有 {} 个条目未对齐", issues.len() - 5));
    }

    parts.join("；")
}

fn rewrite_aligned(
    path: &Path,
    output: &mut fs::File,
    native_packaging: NativeLibraryPackaging,
    original: Option<&Path>,
) -> Result<()> {
    let mut archive = crate::protection_report::checked_archive(path)?;
    let mut source = original
        .map(crate::protection_report::checked_archive)
        .transpose()?;
    // 只有原包包含资源时才替换重编条目，保持无资源包原来的校验语义。
    if let Some(zip) = source.as_ref() {
        let mut has_resources = false;
        for name in zip.file_names() {
            if is_resource_entry(&name?) {
                has_resources = true;
                break;
            }
        }
        if !has_resources {
            source = None;
        }
    }

    let mut writer = ZipWriter::new(io::BufWriter::new(output));
    // zip 9 移除了 raw ZIP64 注释 API；标准归档注释仍按原字节保留。
    writer
        .set_raw_comment(archive.comment().to_vec().into_boxed_slice())
        .context("写入 APK 注释失败")?;

    let mut buffer = vec![0u8; 64 * 1024];

    let replace = source.is_some();
    for (zip, resources) in
        std::iter::once((&mut archive, false)).chain(source.iter_mut().map(|z| (z, true)))
    {
        for i in 0..zip.len() {
            let entry = zip.by_index_data(i)?;
            let name = entry.name()?;
            if replace && is_resource_entry(&name) != resources {
                continue;
            }
            let name = name.into_owned();
            let mut file = zip
                .by_index(i)
                .with_context(|| format!("读取 ZIP 条目失败: index={i}"))?;
            let options = build_file_options(&file, &name, native_packaging)?;

            if file.is_dir() || is_directory_name(&name) {
                writer
                    .add_directory(name, options)
                    .context("写入目录条目失败")?;
                continue;
            }

            writer.start_file(name, options).context("写入文件头失败")?;
            loop {
                let read = file.read(&mut buffer).context("读取 ZIP 条目数据失败")?;
                if read == 0 {
                    break;
                }
                writer
                    .write_all(&buffer[..read])
                    .context("写入对齐后的 ZIP 数据失败")?;
            }
        }
    }
    writer
        .finish()
        .context("完成 APK 对齐写入失败")?
        .flush()
        .context("刷新 APK 缓冲区失败")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;
    use tempfile::tempdir;
    use zip::ZipArchive;

    #[test]
    fn 独立对齐保留输入且失败不破坏已有输出() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("a.apk");
        let output = dir.path().join("b.apk");
        make_sample_apk(&input);
        let bytes = fs::read(&input).unwrap();
        align_into(&input, &output, NativeLibraryPackaging::Preserve).unwrap();
        assert_eq!(fs::read(&input).unwrap(), bytes);
        assert!(verify_apk_alignment(&output).unwrap().is_empty());
        let good = fs::read(&output).unwrap();
        fs::write(&input, b"invalid").unwrap();
        assert!(align_into(&input, &output, NativeLibraryPackaging::Preserve).is_err());
        assert_eq!(fs::read(output).unwrap(), good);
    }

    #[test]
    fn 已对齐快照逐字节保留且拒绝内容损坏() {
        let dir = tempdir().unwrap();
        let apk = dir.path().join("in.apk");
        let aligned = dir.path().join("aligned.apk");
        let snapshot = dir.path().join("snapshot.apk");
        make_sample_apk(&apk);
        prepare_signing_input(&apk, &aligned).unwrap();
        assert!(verify_apk_alignment(&aligned).unwrap().is_empty());
        prepare_signing_input(&aligned, &snapshot).unwrap();
        let mut bytes = fs::read(&aligned).unwrap();
        assert_eq!(bytes, fs::read(&snapshot).unwrap());
        let start = ZipArchive::new(std::io::Cursor::new(&bytes))
            .unwrap()
            .by_name("res/raw/payload.bin")
            .unwrap()
            .data_start()
            .unwrap();
        bytes[start as usize] ^= 1;
        fs::write(&aligned, bytes).unwrap();
        assert!(prepare_signing_input(&aligned, &dir.path().join("bad.apk")).is_err());
    }

    #[test]
    fn 合并资源与对齐写入时保留主次文件原有压缩方式() {
        let dir = tempdir().unwrap();
        let original = dir.path().join("original.apk");
        let output = dir.path().join("out.apk");
        make_sample_apk(&original);
        let mut zip = ZipWriter::new(fs::File::create(&output).unwrap());
        let methods = [
            ("classes.dex", CompressionMethod::Deflated),
            ("classes2.dex", CompressionMethod::Stored),
        ];
        for (name, method) in methods {
            zip.start_file(
                name,
                SimpleFileOptions::default().compression_method(method),
            )
            .unwrap();
            zip.write_all(&(0..=255).collect::<Vec<u8>>()).unwrap();
        }
        drop(zip.finish().unwrap());
        align_with_resources(
            &output,
            &output,
            NativeLibraryPackaging::Preserve,
            Some(&original),
        )
        .unwrap();
        let mut result = ZipArchive::new(fs::File::open(&output).unwrap()).unwrap();
        for (name, method) in methods {
            assert_eq!(result.by_name(name).unwrap().compression(), method);
        }
        assert!(result.by_name("res/raw/payload.bin").is_ok());
        assert!(verify_apk_alignment(&output).unwrap().is_empty());
    }

    fn make_sample_apk(path: &Path) {
        let file = fs::File::create(path).unwrap();
        let mut writer = ZipWriter::new(file);

        writer
            .start_file(
                "AndroidManifest.xml",
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )
            .unwrap();
        writer.write_all(b"<manifest />").unwrap();

        writer
            .start_file(
                "lib/arm64-v8a/libdemo.so",
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )
            .unwrap();
        writer.write_all(&vec![0x5Au8; 8192]).unwrap();

        writer
            .start_file(
                "res/raw/payload.bin",
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .unwrap();
        writer.write_all(b"payload").unwrap();

        writer.finish().unwrap();
    }

    fn find_system_zipalign() -> Option<PathBuf> {
        if let Ok(path) = std::env::var("ANDROID_ZIPALIGN") {
            let candidate = PathBuf::from(path);
            if candidate.exists() {
                return Some(candidate);
            }
        }

        let mut roots = Vec::new();
        if let Ok(root) = std::env::var("ANDROID_SDK_ROOT") {
            roots.push(PathBuf::from(root));
        }
        if let Ok(root) = std::env::var("ANDROID_HOME") {
            roots.push(PathBuf::from(root));
        }
        if let Ok(home) = std::env::var("HOME") {
            let home = PathBuf::from(home);
            roots.push(home.join("Library/Android/sdk"));
            roots.push(home.join("Android/Sdk"));
        }

        for root in roots {
            let build_tools = root.join("build-tools");
            if !build_tools.exists() {
                continue;
            }

            let Ok(entries) = fs::read_dir(&build_tools) else {
                continue;
            };

            let mut candidates = entries
                .filter_map(|entry| entry.ok().map(|it| it.path().join("zipalign")))
                .filter(|path| path.exists())
                .collect::<Vec<_>>();
            candidates.sort();
            if let Some(path) = candidates.pop() {
                return Some(path);
            }
        }

        None
    }

    #[test]
    fn required_alignment_matches_android_zipalign_rule() {
        assert_eq!(
            required_alignment("lib/arm64-v8a/libdemo.so"),
            SHARED_LIB_ALIGNMENT
        );
        assert_eq!(
            required_alignment("lib/x86_64/libdemo.so"),
            SHARED_LIB_ALIGNMENT
        );
        assert_eq!(
            required_alignment("assets/protector/aenc/libdemo.so"),
            SHARED_LIB_ALIGNMENT
        );
        assert_eq!(required_alignment("classes.dex"), DEFAULT_ALIGNMENT);
        assert_eq!(
            required_alignment("lib/arm64-v8a/libdemo.txt"),
            DEFAULT_ALIGNMENT
        );
    }

    #[test]
    fn verify_detects_unaligned_entries() {
        let dir = tempdir().unwrap();
        let apk = dir.path().join("sample.apk");
        make_sample_apk(&apk);

        let issues = verify_apk_alignment(&apk).unwrap();
        assert!(!issues.is_empty());
        assert!(issues
            .iter()
            .any(|it| it.name == "lib/arm64-v8a/libdemo.so"));
    }

    #[test]
    fn align_apk_rewrites_entries_with_expected_alignment() {
        let dir = tempdir().unwrap();
        let apk = dir.path().join("sample.apk");
        make_sample_apk(&apk);

        align_apk(&apk).unwrap();

        let issues = verify_apk_alignment(&apk).unwrap();
        assert!(issues.is_empty(), "仍存在未对齐条目: {issues:?}");

        let file = fs::File::open(&apk).unwrap();
        let mut archive = ZipArchive::new(file).unwrap();

        let so_offset = archive
            .by_name("lib/arm64-v8a/libdemo.so")
            .unwrap()
            .data_start()
            .unwrap();
        assert_eq!(so_offset % SHARED_LIB_ALIGNMENT as u64, 0);

        let payload_offset = archive
            .by_name("res/raw/payload.bin")
            .unwrap()
            .data_start()
            .unwrap();
        assert_eq!(payload_offset % DEFAULT_ALIGNMENT as u64, 0);
    }

    #[test]
    fn store_native_libraries_rewrites_only_so_as_stored() {
        let dir = tempdir().unwrap();
        let apk = dir.path().join("sample.apk");
        make_sample_apk(&apk);

        align_apk_with_native_packaging(&apk, NativeLibraryPackaging::Store).unwrap();

        assert!(inspect_layout(&apk, false).unwrap().1.is_empty());
        let file = fs::File::open(&apk).unwrap();
        let mut archive = ZipArchive::new(file).unwrap();
        assert_eq!(
            archive
                .by_name("lib/arm64-v8a/libdemo.so")
                .unwrap()
                .compression(),
            CompressionMethod::Stored
        );
        assert_eq!(
            archive
                .by_name("AndroidManifest.xml")
                .unwrap()
                .compression(),
            CompressionMethod::Deflated
        );
    }

    #[test]
    fn preserve_native_libraries_keeps_compression_method() {
        let dir = tempdir().unwrap();
        let apk = dir.path().join("sample.apk");
        make_sample_apk(&apk);

        align_apk(&apk).unwrap();

        assert_eq!(
            inspect_layout(&apk, false).unwrap().1,
            vec!["lib/arm64-v8a/libdemo.so"]
        );
    }

    #[test]
    fn align_apk_preserves_entry_contents() {
        let dir = tempdir().unwrap();
        let apk = dir.path().join("sample.apk");
        make_sample_apk(&apk);

        align_apk(&apk).unwrap();

        let file = fs::File::open(&apk).unwrap();
        let mut archive = ZipArchive::new(file).unwrap();

        let mut manifest = String::new();
        archive
            .by_name("AndroidManifest.xml")
            .unwrap()
            .read_to_string(&mut manifest)
            .unwrap();
        assert_eq!(manifest, "<manifest />");

        let mut so = Vec::new();
        archive
            .by_name("lib/arm64-v8a/libdemo.so")
            .unwrap()
            .read_to_end(&mut so)
            .unwrap();
        assert_eq!(so.len(), 8192);
        assert!(so.iter().all(|b| *b == 0x5A));
    }

    #[test]
    fn format_alignment_issues_limits_output() {
        let issues = (0..7)
            .map(|index| AlignmentIssue {
                name: format!("lib/arm64-v8a/libdemo{index}.so"),
                required: SHARED_LIB_ALIGNMENT as u64,
                actual: index + 1,
            })
            .collect::<Vec<_>>();

        let message = format_alignment_issues(&issues);
        assert!(message.contains("libdemo0.so"));
        assert!(message.contains("另有 2 个条目未对齐"));
        assert!(!message.contains("libdemo6.so 需要"));
    }

    #[test]
    fn align_apk_matches_official_zipalign_verification() {
        let Some(zipalign) = find_system_zipalign() else {
            eprintln!("跳过交叉验证：未找到系统 zipalign");
            return;
        };

        let dir = tempdir().unwrap();
        let apk = dir.path().join("sample.apk");
        make_sample_apk(&apk);

        align_apk(&apk).unwrap();

        let output = Command::new(&zipalign)
            .args(["-c", "-P", "16", "4"])
            .arg(&apk)
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "官方 zipalign 校验失败: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
