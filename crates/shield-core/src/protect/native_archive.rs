//! 受限 ustar.zst 原生归档：库进入既有 PSO4 链路，业务解压的仅是无代码引用。
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

const MAX_EXPANDED: u64 = 128 * 1024 * 1024;
const MAX_SO: usize = 32 * 1024 * 1024;
const ABIS: [&str; 4] = ["arm64-v8a", "armeabi-v7a", "x86", "x86_64"];

struct Entry {
    offset: usize,
    size: usize,
    name: String,
    library: bool,
}

fn octal(bytes: &[u8]) -> Result<usize> {
    let text = std::str::from_utf8(bytes)?.trim_matches(['\0', ' ']);
    ensure!(
        !text.is_empty() && text.bytes().all(|b| (b'0'..=b'7').contains(&b)),
        "归档数字字段无效"
    );
    Ok(usize::from_str_radix(text, 8)?)
}

fn text(bytes: &[u8]) -> Result<&str> {
    Ok(std::str::from_utf8(
        bytes.split(|b| *b == 0).next().unwrap_or_default(),
    )?)
}

fn entries(tar: &[u8]) -> Result<Vec<Entry>> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    let mut offset = 0usize;
    loop {
        let h = tar.get(offset..offset + 512).context("原生归档被截断")?;
        if h.iter().all(|b| *b == 0) {
            ensure!(
                tar.len() >= offset + 1024 && tar[offset..].iter().all(|b| *b == 0),
                "归档结束块或尾部无效"
            );
            break;
        }
        ensure!(result.len() < 1024, "原生归档条目过多");
        ensure!(&h[257..262] == b"ustar", "仅支持受限 ustar 原生归档");
        let checksum: usize = h
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    *b as usize
                }
            })
            .sum();
        ensure!(octal(&h[148..156])? == checksum, "原生归档校验和无效");
        ensure!(
            matches!(h[156], 0 | b'0' | b'5'),
            "不支持归档链接、长名称或扩展条目"
        );
        let mut name = text(&h[..100])?.to_string();
        let prefix = text(&h[345..500])?;
        if !prefix.is_empty() {
            name = format!("{prefix}/{name}");
        }
        if let Some(stripped) = name.strip_prefix("./") {
            name = stripped.to_string();
        }
        let clean = name.trim_end_matches('/');
        ensure!(
            !clean.starts_with('/')
                && !clean.contains('\\')
                && !clean.chars().any(char::is_control)
                && (clean.is_empty()
                    || clean
                        .split('/')
                        .all(|p| !p.is_empty() && p != "." && p != "..")),
            "原生归档路径无效"
        );
        ensure!(seen.insert(name.clone()), "原生归档含重复路径");
        let size = octal(&h[124..136])?;
        ensure!(h[156] != b'5' || size == 0, "归档目录包含数据");
        let end = offset
            .checked_add(512)
            .and_then(|v| v.checked_add(size))
            .context("原生归档大小溢出")?;
        let body = tar.get(offset + 512..end).context("原生归档数据截断")?;
        let library = body.starts_with(b"\x7fELF");
        if library {
            let parts: Vec<_> = clean.split('/').collect();
            ensure!(
                parts.len() == 2
                    && ABIS.contains(&parts[0])
                    && parts[1].starts_with("lib")
                    && parts[1].ends_with(".so")
                    && (7..=128).contains(&parts[1].len())
                    && parts[1]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.+".contains(&b)),
                "原生归档 ELF 路径不受支持"
            );
            ensure!(size <= MAX_SO, "归档 SO 超过运行时限制");
        } else if h[156] != b'5'
            && name.ends_with(".so")
            && body != marker(name.rsplit('/').next().context("SO 名称缺失")?).as_slice()
        {
            bail!("原生归档 SO 缺少 ELF 头，拒绝不完整覆盖");
        }
        result.push(Entry {
            offset,
            size,
            name,
            library,
        });
        offset = end
            .checked_add((512 - size % 512) % 512)
            .context("原生归档对齐溢出")?;
    }
    Ok(result)
}

fn marker(name: &str) -> Vec<u8> {
    let mut bytes = b"MSNR\0\0\0\x01".to_vec();
    bytes.extend_from_slice(&Sha256::digest(name.as_bytes()));
    bytes
}

fn header_size(header: &mut [u8], size: usize) {
    header[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    header[148..156].fill(b' ');
    let sum: usize = header.iter().map(|b| *b as usize).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

/// 仅修改临时 APK 目录；所有移出的 ELF 必须在随后保护阶段逐一核验成功。
pub(crate) fn promote(apk: &Path, supported: bool) -> Result<Vec<String>> {
    if !apk.join("assets").exists() {
        return Ok(Vec::new());
    }
    let mut archives = Vec::new();
    for file in walkdir::WalkDir::new(apk.join("assets")).follow_links(false) {
        let file = file?;
        if file.file_type().is_file()
            && file
                .file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".tar.zst")
        {
            archives.push(file.into_path());
        }
    }
    archives.sort();
    let mut promoted = Vec::new();
    for path in archives {
        ensure!(
            fs::metadata(&path)?.len() <= 64 * 1024 * 1024,
            "原生压缩归档过大"
        );
        let decoder = zstd::stream::read::Decoder::new(fs::File::open(&path)?)?;
        let mut tar = Vec::new();
        decoder.take(MAX_EXPANDED + 1).read_to_end(&mut tar)?;
        ensure!(tar.len() as u64 <= MAX_EXPANDED, "原生归档解压预算不足");
        let rows =
            entries(&tar).with_context(|| format!("解析原生归档 {} 失败", path.display()))?;
        if !rows.iter().any(|r| r.library) {
            continue;
        }
        ensure!(
            supported,
            "当前 Runtime 不支持原生归档引用，请改用 API 21 以上的新资源"
        );
        for row in rows.iter().filter(|r| r.library) {
            let target = apk.join("lib").join(&row.name);
            ensure!(!target.exists(), "归档库与现有原生库重名：{}", row.name);
        }
        let mut staged = tempfile::NamedTempFile::new_in(path.parent().context("归档没有父目录")?)?;
        {
            let mut encoder = zstd::stream::write::Encoder::new(staged.as_file_mut(), 3)?;
            for row in rows {
                let mut header = tar[row.offset..row.offset + 512].to_vec();
                let reference;
                let body = if row.library {
                    let target = apk.join("lib").join(&row.name);
                    fs::create_dir_all(target.parent().context("SO 没有父目录")?)?;
                    fs::write(&target, &tar[row.offset + 512..row.offset + 512 + row.size])?;
                    reference = marker(row.name.rsplit('/').next().context("SO 名称缺失")?);
                    promoted.push(row.name);
                    header_size(&mut header, reference.len());
                    reference.as_slice()
                } else {
                    &tar[row.offset + 512..row.offset + 512 + row.size]
                };
                encoder.write_all(&header)?;
                encoder.write_all(body)?;
                encoder.write_all(&[0u8; 512][..(512 - body.len() % 512) % 512])?;
            }
            encoder.write_all(&[0u8; 1024])?;
            encoder.finish()?;
        }
        staged.persist(&path).map_err(|e| e.error)?;
    }
    Ok(promoted)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tar(name: &str, kind: u8, body: &[u8]) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[257..263].copy_from_slice(b"ustar\0");
        h[156] = kind;
        header_size(&mut h, body.len());
        h.extend_from_slice(body);
        h.resize(h.len().div_ceil(512) * 512 + 1024, 0);
        h
    }
    #[test]
    fn bounded_tar_rejects_links_traversal_checksum_truncation_and_duplicates() {
        let good = tar("arm64-v8a/libtest.so", b'0', b"\x7fELFtest");
        assert!(entries(&good).unwrap()[0].library);
        for name in [
            "../libtest.so",
            "/arm64-v8a/libtest.so",
            "arm64-v8a/../libtest.so",
            "other/libtest.so",
        ] {
            assert!(entries(&tar(name, b'0', b"\x7fELFtest")).is_err());
        }
        assert!(entries(&tar("arm64-v8a/libtest.so", b'2', b"")).is_err());
        let mut bad = good.clone();
        bad[1] ^= 1;
        assert!(entries(&bad).is_err());
        assert!(entries(&good[..513]).is_err());
        let mut repeated = good[..1024].to_vec();
        repeated.extend_from_slice(&good);
        assert!(entries(&repeated).is_err());
    }
    #[test]
    fn reference_replaces_code_and_requires_current_runtime() {
        let temp = tempfile::tempdir().unwrap();
        let assets = temp.path().join("assets");
        fs::create_dir(&assets).unwrap();
        let original = tar("arm64-v8a/libtest.so", b'0', b"\x7fELFtest");
        let archive = assets.join("libs.tar.zst");
        fs::write(&archive, zstd::encode_all(original.as_slice(), 1).unwrap()).unwrap();
        assert!(promote(temp.path(), false).is_err());
        assert!(!temp.path().join("lib").exists());
        assert_eq!(
            promote(temp.path(), true).unwrap(),
            ["arm64-v8a/libtest.so"]
        );
        let new = zstd::decode_all(fs::File::open(&archive).unwrap()).unwrap();
        let rows = entries(&new).unwrap();
        assert!(!rows[0].library);
        assert_eq!(rows[0].size, 40);
        assert_eq!(&new[512..552], marker("libtest.so").as_slice());
        assert_eq!(
            fs::read(temp.path().join("lib/arm64-v8a/libtest.so")).unwrap(),
            b"\x7fELFtest"
        );
    }
    #[test]
    #[ignore = "需要本机历史 APK，显式运行"]
    fn historical_archive() {
        let source = std::env::var("SHELLSMITH_HISTORY_APK").unwrap();
        let mut apk = zip::ZipArchive::new(fs::File::open(source).unwrap()).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let assets = temp.path().join("assets/native");
        fs::create_dir_all(&assets).unwrap();
        let mut out = fs::File::create(assets.join("native-libs.tar.zst")).unwrap();
        std::io::copy(
            &mut apk.by_name("assets/native/native-libs.tar.zst").unwrap(),
            &mut out,
        )
        .unwrap();
        drop(out);
        for i in 0..apk.len() {
            let mut entry = apk.by_index(i).unwrap();
            let name = entry.enclosed_name().unwrap().to_path_buf();
            let entry_name = entry.name().unwrap().to_string();
            let is_dex = name.components().count() == 1
                && entry_name.starts_with("classes")
                && entry_name.ends_with(".dex");
            if entry.is_dir() || (!entry_name.starts_with("lib/") && !is_dex) {
                continue;
            }
            let target = temp.path().join(name);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::io::copy(&mut entry, &mut fs::File::create(target).unwrap()).unwrap();
        }
        let promoted = promote(temp.path(), true).unwrap();
        assert!(promoted.len() >= 7);
        assert!(promoted.contains(&"arm64-v8a/libOpusJNI.so".to_string()));
        let (report, transitions) = crate::protect::xop_pvm2::transform_native_sos(
            &which::which("java").unwrap(),
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tools/xop-pvm2-packer.jar")
                .canonicalize()
                .unwrap(),
            temp.path(),
            &crate::dex_packer::derive_native_so_key(&[7; 32], &"A".repeat(64)),
            &promoted,
            &[],
            true,
        )
        .unwrap();
        for path in &promoted {
            assert!(transitions.contains_key(path), "未保护归档库 {path}");
        }
        println!(
            "ARCHIVE_NATIVE_COVERAGE protected={} archived={} skipped={}",
            report.encrypted_files,
            promoted.len(),
            report.skipped
        );
    }
}
