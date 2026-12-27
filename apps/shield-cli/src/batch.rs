use crate::args::BatchArgs;
use anyhow::{ensure, Context, Result};
use shield_core::{
    batch::{self, Package, ReportRow, Scan},
    utils::no_window_command,
};
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

struct Run<'a> {
    args: &'a BatchArgs,
    scan: &'a Scan,
    directory: &'a Path,
    config: Option<&'a Path>,
    cli: PathBuf,
    cert: Option<String>,
}
fn run_stage(command: &mut Command, stage: &str) -> Result<()> {
    // 逐行消费子进程的事件，避免将整份加固日志留在内存或写进可分享的报告。
    use std::io::{BufRead, BufReader};
    let mut child = command.stdout(Stdio::piped()).spawn()?;
    let mut message = None;
    if let Some(stdout) = child.stdout.take() {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                if v["type"] == "error" {
                    message = v["message"]
                        .as_str()
                        .map(|s| s.chars().take(512).collect::<String>());
                }
            }
        }
    }
    ensure!(
        child.wait()?.success(),
        "{stage} · {}",
        message.as_deref().unwrap_or("子进程未正常完成")
    );
    Ok(())
}

impl Run<'_> {
    fn command(&self, kind: &str, input: &Path, output: &Path) -> Command {
        let a = self.args;
        let mut c = no_window_command(&self.cli);
        c.arg(kind)
            .arg("-i")
            .arg(input)
            .arg("-o")
            .arg(output)
            .arg("--json")
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        if let Some(config) = self.config {
            c.arg("--config").arg(config);
        }
        if let Some(v) = &a.apksigner {
            c.arg("--apksigner").arg(v);
        }
        if kind != "sign" {
            let profile = if kind == "protect-aab" {
                a.aab_profile.as_ref().unwrap_or(&a.profile)
            } else {
                &a.profile
            };
            c.arg("--profile").arg(profile);
            if let Some(v) = &a.resources {
                c.arg("--resources").arg(v);
            }
            if let Some(v) = &a.apktool {
                c.arg("--apktool").arg(v);
            }
        }
        if kind != "protect" {
            if let Some(v) = &a.ks {
                c.arg("--ks").arg(v);
            }
            if let Some(v) = &a.key_alias {
                c.arg("--key-alias").arg(v);
            }
            c.arg("--ks-type").arg(&a.ks_type);
        } else {
            c.env_remove("MOCIKA_SHIELD_KS_PASS")
                .env_remove("MOCIKA_SHIELD_KEY_PASS");
        }
        c
    }

    fn execute(&self, p: &Package, stage: &mut &'static str) -> Result<()> {
        let a = self.args;
        let out = self.directory.join(&p.filename);
        batch::check_space(self.directory, p.bytes)?;
        batch::verify_input(&p.input, &p.digest).context("输入复核失败")?;
        batch::verify_destination(&self.scan.roots, &out).context("输出检查失败")?;
        if p.filename.ends_with(".aab") {
            *stage = "AAB 加固与签名";
            let mut c = self.command("protect-aab", &p.input, &out);
            c.arg("--bundletool")
                .arg(a.bundletool.as_ref().context("缺少 --bundletool")?)
                .arg("--aapt2")
                .arg(a.aapt2.as_ref().context("缺少 --aapt2")?);
            if let Some(v) = &a.runtime_cert_sha256 {
                c.arg("--runtime-cert-sha256").arg(v);
            }
            if a.allow_upload_cert_binding {
                c.arg("--allow-upload-cert-binding");
            }
            if let Some(v) = &a.xop_pvm2_packer {
                c.arg("--xop-pvm2-packer").arg(v);
                for prefix in &a.xop_true_vmp_prefix {
                    c.arg("--xop-true-vmp-prefix").arg(prefix);
                }
            }
            if a.play_delivery_adapter {
                c.arg("--play-delivery-adapter");
            }
            run_stage(&mut c, "AAB 加固或签名失败")?;
        } else {
            let tmp = a.auto_sign.then(tempfile::tempdir).transpose()?;
            let unsigned = tmp
                .as_ref()
                .map(|dir| dir.path().join("unsigned.apk"))
                .unwrap_or_else(|| out.clone());
            let mut command = self.command("protect", &p.input, &unsigned);
            if a.auto_sign {
                // 由核心在一次验签内核对证书。加固子进程只能拿到指纹，不能读取签名密码。
                command
                    .arg("--expected-output-cert-sha256")
                    .arg(self.cert.as_deref().context("缺少签名证书指纹")?);
            }
            *stage = "APK 加固与证书检查";
            run_stage(&mut command, "APK 加固或证书检查失败")?;
            if a.auto_sign {
                batch::verify_destination(&self.scan.roots, &out)?;
                *stage = "APK 签名";
                run_stage(&mut self.command("sign", &unsigned, &out), "APK 签名失败")?;
            }
        }
        *stage = "产物检查";
        ensure!(out.is_file(), "未找到产物");
        *stage = "完成";
        Ok(())
    }
}
pub(crate) fn run(args: BatchArgs, config: Option<&Path>) -> Result<()> {
    let scan = batch::scan(&args.input, args.recursive)?;
    for reason in &scan.skipped {
        eprintln!("{reason}");
    }
    ensure!(!scan.files.is_empty(), "没有可处理的 APK 或 AAB");
    let limit = usize::from(args.jobs).min(scan.limit).min(scan.files.len());
    let root = args.output.as_ref().unwrap_or(&scan.directory);
    println!(
        "{} 个原包 · 并发 {} · {}",
        scan.files.len(),
        limit,
        root.display()
    );
    if args.dry_run {
        for p in &scan.files {
            println!("{} · {} → {}", p.channel, p.input.display(), p.filename);
        }
        return Ok(());
    }
    let aab = scan.files.iter().any(|p| p.filename.ends_with(".aab"));
    if aab {
        ensure!(
            args.bundletool.is_some() && args.aapt2.is_some(),
            "AAB 需要 --bundletool 和 --aapt2"
        );
        ensure!(
            args.runtime_cert_sha256.is_some() || args.allow_upload_cert_binding,
            "AAB 需要最终签名证书 SHA-256 或明确选用本地测试"
        );
    }
    let cert = if args.auto_sign || aab {
        let pass =
            std::env::var("MOCIKA_SHIELD_KS_PASS").context("请设置 MOCIKA_SHIELD_KS_PASS")?;
        let fingerprint = shield_core::extract_keystore_cert_fingerprint(
            args.ks.as_ref().context("需要 --ks")?,
            args.key_alias.as_deref().context("需要 --key-alias")?,
            &pass,
            Some(&args.ks_type),
        )?;
        Some(shield_core::normalize_fingerprint(&fingerprint))
    } else {
        None
    };
    let directory = batch::allocate(&scan.roots, root, scan.files.iter().map(|p| p.bytes).sum())?;
    let run = Run {
        args: &args,
        scan: &scan,
        config,
        directory: &directory,
        cli: std::env::current_exe()?,
        cert,
    };
    println!("批次目录 {}", directory.display());
    let largest = scan.files.iter().map(|p| p.bytes).max().unwrap_or_default();
    let next = AtomicUsize::new(0);
    // 每个工作线程同一时间最多管理一个子进程，隔离单包命令的日志和全局状态。
    let mut results = std::thread::scope(|scope| -> Result<Vec<_>> {
        let workers = (0..limit)
            .map(|lane| {
                let next = &next;
                let run = &run;
                let scan = &scan;
                let args = &args;
                scope.spawn(move || {
                    let mut rows = Vec::new();
                    while next.load(Ordering::Relaxed) < scan.files.len() {
                        // 资源减少时让多余工作槽等待，不中断已经在写入的产物。
                        if lane > 0 && lane >= batch::worker_limit(largest) {
                            std::thread::sleep(std::time::Duration::from_millis(750));
                            continue;
                        }
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(p) = scan.files.get(i) else { break };
                        let started = std::time::Instant::now();
                        let mut stage = "输入与输出复核";
                        let status: String = match run.execute(p, &mut stage) {
                            Ok(()) => "succeeded".into(),
                            Err(e) => {
                                eprintln!("{} · {e:#}", p.channel);
                                "failed".into()
                            }
                        };
                        println!("{} · {} · {}", p.channel, p.filename, status);
                        rows.push((
                            i,
                            ReportRow {
                                project: args.project.clone(),
                                channel: p.channel.clone(),
                                input: p
                                    .input
                                    .file_name()
                                    .unwrap_or_default()
                                    .to_string_lossy()
                                    .into_owned(),
                                output: p.filename.clone(),
                                input_bytes: Some(p.bytes),
                                output_bytes: if status == "succeeded" {
                                    std::fs::metadata(run.directory.join(&p.filename))
                                        .ok()
                                        .map(|m| m.len())
                                } else {
                                    None
                                },
                                elapsed_ms: Some(started.elapsed().as_millis() as u64),
                                signed: (status == "succeeded")
                                    .then_some(args.auto_sign || p.filename.ends_with(".aab")),
                                stage: Some(stage.into()),
                                status,
                                ..Default::default()
                            },
                        ));
                    }
                    rows
                })
            })
            .collect::<Vec<_>>();
        let mut rows = Vec::new();
        for worker in workers {
            rows.extend(
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("批量工作线程异常"))?,
            );
        }
        Ok(rows)
    })?;
    results.sort_by_key(|(i, _)| *i);
    let rows = results.into_iter().map(|(_, r)| r).collect::<Vec<_>>();
    batch::report(
        &scan.roots,
        &directory,
        &rows,
        args.report.iter().any(|s| s == "json"),
        args.report.iter().any(|s| s == "html"),
    )?;
    let failed = rows.iter().filter(|r| r.status == "failed").count();
    ensure!(failed == 0, "失败 {failed} 项，请检查批次报告");
    Ok(())
}
