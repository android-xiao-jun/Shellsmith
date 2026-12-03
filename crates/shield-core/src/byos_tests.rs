//! 直接使用发布运行时解析器验收打包器，避免只证明两份测试模拟代码互相兼容。
#[allow(dead_code)]
#[path = "../../../shield-stub/src/main/rust/src/bin_loader.rs"]
mod bin_loader;
#[allow(dead_code)]
#[path = "../../../shield-stub/src/main/rust/src/crypto.rs"]
mod crypto;

#[test]
fn 独立运行时复用认证协议且不能冒充完整_dex_载荷() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("xop-pvm2.bin");
    std::fs::write(&input, b"runtime-code").unwrap();
    let cert = "A".repeat(64);
    let key = [9; 32];
    for byos in [None, Some(("runtime-token", "https://keys.example/app"))] {
        for layers in 1..=3 {
            let output = dir.path().join("runtime.bin");
            crate::dex_packer::pack_runtime_sidecar(&input, &output, &key, &cert, byos, layers)
                .unwrap();
            let bytes = std::fs::read(&output).unwrap();
            let fetch = |_: &str, _: &str, _: &str| Ok(key.to_vec());
            let restored = bin_loader::parse_xop_pvm2_payload_with_fetch(
                &mut bytes.clone(),
                cert.as_bytes(),
                fetch,
            )
            .unwrap();
            assert_eq!(restored.1.unwrap().0, b"runtime-code");
            assert_eq!(
                *restored.2,
                crypto::derive_assets_pas2_key(&key, cert.as_bytes())
            );
            assert_eq!(
                *restored.3,
                crypto::derive_native_so_key(&key, cert.as_bytes())
            );
            assert!(bin_loader::parse_and_decompress_payload_with_fetch(
                &bytes,
                cert.as_bytes(),
                fetch
            )
            .is_err());
            assert!(bin_loader::parse_xop_pvm2_payload_with_fetch(
                &mut bytes.clone(),
                b"WRONG",
                fetch
            )
            .is_err());
            let mut bad = bytes.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(bin_loader::parse_xop_pvm2_payload_with_fetch(
                &mut bad,
                cert.as_bytes(),
                fetch
            )
            .is_err());
            if byos.is_some() {
                assert!(!bytes.windows(key.len()).any(|value| value == key));
                assert!(bin_loader::parse_xop_pvm2_payload(&bytes, cert.as_bytes()).is_err());
            }
            crate::dex_packer::pack_runtime_sidecar(&input, &output, &key, &cert, byos, layers)
                .unwrap();
            assert_ne!(
                bytes,
                std::fs::read(&output).unwrap(),
                "两次封装不能复用 nonce"
            );
        }
    }
    let apk = dir.path().join("apk");
    std::fs::create_dir(&apk).unwrap();
    let mut dex = vec![0; 112];
    dex[..8].copy_from_slice(b"dex\n035\0");
    dex[32..36].copy_from_slice(&112u32.to_le_bytes());
    dex[36..40].copy_from_slice(&112u32.to_le_bytes());
    dex[40..44].copy_from_slice(&0x12345678u32.to_le_bytes());
    std::fs::write(apk.join("classes.dex"), &dex).unwrap();
    std::fs::write(apk.join("xop-pvm2.bin"), b"runtime-code").unwrap();
    std::fs::write(
        apk.join("AndroidManifest.xml"),
        "<manifest><application></application></manifest>",
    )
    .unwrap();
    let identity = crate::protect::dex::process_dex(
        &apk,
        &cert,
        &key,
        1,
        Some(("token", "https://keys.example/app")),
        false,
        false,
    )
    .unwrap();
    let runtime = std::fs::read(apk.join(crate::dex_packer::RUNTIME_SIDECAR_PATH)).unwrap();
    assert_eq!(&runtime[..4], b"MSHD");
    assert_eq!(
        u32::from_le_bytes(runtime[4..8].try_into().unwrap()) as usize,
        runtime.len() - 8
    );
    crate::protect::manifest::add_cache_identity(&apk, &identity).unwrap();
    let manifest = std::fs::read_to_string(apk.join("AndroidManifest.xml")).unwrap();
    assert!(manifest.contains(&format!(
        "CACHE_RUNTIME_SHA256\" android:value=\"{:x}\"",
        Sha256::digest(&runtime)
    )));
    assert!(crate::protect::manifest::add_cache_identity(&apk, &identity).is_err());
    let collision = dir.path().join("collision");
    std::fs::create_dir_all(collision.join("assets/protector")).unwrap();
    std::fs::write(collision.join("classes.dex"), dex).unwrap();
    std::fs::write(
        collision.join(crate::dex_packer::RUNTIME_SIDECAR_PATH),
        b"occupied",
    )
    .unwrap();
    assert!(
        crate::protect::dex::process_dex(&collision, &cert, &key, 1, None, false, false).is_err()
    );
}

#[test]
fn v7_requires_external_key_and_authenticates_header_and_payload() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input");
    std::fs::create_dir(&input).unwrap();
    std::fs::write(input.join("classes.dex"), b"authorized-test-dex").unwrap();
    std::fs::write(input.join("xop-pvm2.bin"), b"test-sidecar").unwrap();
    let output = dir.path().join("payload");
    let cert = "A".repeat(64);
    let (key, _, salt) = crate::project_protection::build_material(
        &dir.path().join("project"),
        "com.example.byos",
        &cert,
        true,
    )
    .unwrap();
    assert!(salt.is_none());
    let (project_key, _, _) = crate::project_protection::build_material(
        &dir.path().join("project"),
        "com.example.byos",
        &cert,
        false,
    )
    .unwrap();
    for layers in 1..=3 {
        crate::dex_packer::pack_dex_files_byos(
            &input,
            &output,
            &key,
            &cert,
            "test-token",
            "https://keys.example/app",
            layers,
        )
        .unwrap();
        let data = std::fs::read(&output).unwrap();
        assert_eq!(&data[..8], b"DEXB\x07\0\0\0");
        assert!(!data.windows(key.len()).any(|bytes| bytes == key));
        assert_eq!(
            bin_loader::parse_and_decompress_payload(&data, cert.as_bytes())
                .err()
                .unwrap(),
            "BYOS_IKM_REQUIRED"
        );
        let fetch = |url: &str, token: &str, fingerprint: &str| {
            assert_eq!(url, "https://keys.example/app");
            assert_eq!(token, "test-token");
            assert_eq!(fingerprint, cert);
            Ok(key.to_vec())
        };
        let decoded =
            bin_loader::parse_and_decompress_payload_with_fetch(&data, cert.as_bytes(), fetch)
                .unwrap();
        assert_eq!(*decoded.dex_files, [b"authorized-test-dex".to_vec()]);
        assert_eq!(decoded.xop_pvm2.as_ref().unwrap().0, b"test-sidecar");
        let mut seen = Vec::new();
        let streamed = bin_loader::visit_payload_with_fetch(
            &mut data.clone(),
            cert.as_bytes(),
            fetch,
            true,
            |index, bytes| {
                seen.push((index, bytes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(seen, [(0, b"authorized-test-dex".to_vec())]);
        assert!(streamed.dex_files.is_empty());
        assert_eq!(streamed.xop_pvm2, decoded.xop_pvm2);
        let mut tampered = data.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let mut calls = 0;
        assert!(bin_loader::visit_payload_with_fetch(
            &mut tampered,
            cert.as_bytes(),
            fetch,
            true,
            |_, _| {
                calls += 1;
                Ok(())
            }
        )
        .is_err());
        assert_eq!(calls, 0, "认证失败不得向输出目录交付任何 DEX");
        assert!(bin_loader::visit_payload_with_fetch(
            &mut data.clone(),
            cert.as_bytes(),
            fetch,
            true,
            |_, _| { Err("模拟磁盘写入失败".into()) }
        )
        .is_err());
        let cache = bin_loader::parse_xop_pvm2_payload_with_fetch(
            &mut data.clone(),
            cert.as_bytes(),
            fetch,
        )
        .unwrap();
        assert_eq!(cache.1, decoded.xop_pvm2);
        assert_eq!(cache.2, decoded.assets_pas2_key);
        assert_eq!(cache.3, decoded.native_so_key);
        assert!(bin_loader::parse_xop_pvm2_payload(&data, cert.as_bytes()).is_err());
        for wrong_key in [[0; 32], project_key] {
            assert!(bin_loader::parse_and_decompress_payload_with_fetch(
                &data,
                cert.as_bytes(),
                |_, _, _| Ok(wrong_key.to_vec())
            )
            .is_err());
        }
        let public_key =
            crypto::derive_envelope_key(cert.as_bytes(), data[81..97].try_into().unwrap());
        assert!(bin_loader::parse_and_decompress_payload_with_fetch(
            &data,
            cert.as_bytes(),
            |_, _, _| Ok(public_key.to_vec())
        )
        .is_err());
        for offset in [81, data.len() - 1] {
            let mut bad = data.clone();
            bad[offset] ^= 1;
            assert!(bin_loader::parse_and_decompress_payload_with_fetch(
                &bad,
                cert.as_bytes(),
                fetch
            )
            .is_err());
        }
        assert!(bin_loader::parse_and_decompress_payload_with_fetch(
            &data,
            b"wrong",
            |_, _, _| panic!("签名不匹配时不得请求服务")
        )
        .is_err());
        for end in 0..data.len() {
            assert!(bin_loader::parse_and_decompress_payload_with_fetch(
                &data[..end],
                cert.as_bytes(),
                fetch
            )
            .is_err());
        }
    }
}

#[test]
fn v7_cache_without_pvm2_still_requires_a_key() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("classes.dex"), b"cache-test").unwrap();
    let output = dir.path().join("payload");
    let cert = "A".repeat(64);
    crate::dex_packer::pack_dex_files_byos(
        dir.path(),
        &output,
        &[8; 32],
        &cert,
        "cache-test",
        "https://keys.example",
        1,
    )
    .unwrap();
    let bytes = std::fs::read(output).unwrap();
    assert!(bin_loader::parse_xop_pvm2_payload(&bytes, cert.as_bytes()).is_err());
    let decoded = bin_loader::parse_xop_pvm2_payload_with_fetch(
        &mut bytes.clone(),
        cert.as_bytes(),
        |_, _, _| Ok(vec![8; 32]),
    )
    .unwrap();
    assert!(decoded.1.is_none());
}

#[test]
#[ignore = "需要 JDK 17 与已构建的 Xop Packer；执行 Java 白盒检查的跨语言协议回归"]
fn v7_java_whitebox_recognizes_external_key_requirement() {
    use std::io::Write;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input");
    std::fs::create_dir(&input).unwrap();
    std::fs::write(input.join("classes.dex"), b"protocol-only-fixture").unwrap();
    let output = dir.path().join("payload");
    let cert = "A".repeat(64);
    crate::dex_packer::pack_dex_files_byos(
        &input,
        &output,
        &[8; 32],
        &cert,
        "test",
        "https://keys.example",
        1,
    )
    .unwrap();
    let payload = std::fs::read(&output).unwrap();
    assert!(bin_loader::parse_and_decompress_payload_with_fetch(
        &payload,
        cert.as_bytes(),
        |_, _, _| Ok(vec![8; 32])
    )
    .is_ok());
    let jar = root.join("tools/xop-pvm2-packer.jar");
    let classes = dir.path().join("checker");
    std::fs::create_dir(&classes).unwrap();
    let mut javac = crate::utils::no_window_command("javac");
    javac
        .args(["--release", "17", "-cp"])
        .arg(&jar)
        .arg("-d")
        .arg(&classes);
    for name in [
        "Pvm2ProtectionCheck",
        "Pvm2RuntimeImages",
        "ApkRecoveryCheck",
    ] {
        javac.arg(root.join(format!("tests/java/com/yqsh/protector/packer/{name}.java")));
    }
    assert!(javac.status().unwrap().success());
    let classpath = std::env::join_paths([&classes, &jar]).unwrap();
    for (label, data, valid) in [
        ("valid", payload.clone(), true),
        ("truncated", payload[..100].to_vec(), false),
        (
            "unknown",
            {
                let mut p = payload;
                p[4] = 8;
                p
            },
            false,
        ),
    ] {
        let mut dex = b"MSHD".to_vec();
        dex.extend_from_slice(&(data.len() as u32).to_le_bytes());
        dex.extend_from_slice(&data);
        let apk = dir.path().join(format!("{label}.apk"));
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&apk).unwrap());
        zip.start_file("classes.dex", zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(&dex).unwrap();
        zip.finish().unwrap();
        let restored = dir.path().join(label);
        let result = crate::utils::no_window_command("java")
            .args(["-ea", "-cp"])
            .arg(&classpath)
            .arg("com.yqsh.protector.packer.ApkRecoveryCheck")
            .arg(apk)
            .arg(&restored)
            .arg("unused-for-v7")
            .output()
            .unwrap();
        assert_eq!(
            result.status.success(),
            valid,
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        if valid {
            let report: serde_json::Value =
                serde_json::from_slice(&std::fs::read(restored.join("recovery.json")).unwrap())
                    .unwrap();
            assert_eq!(report["status"], "external_key_required");
            assert_eq!(
                report["aead_authentication"],
                "not_verified_without_external_key"
            );
        } else {
            assert!(!restored.join("recovery.json").exists());
        }
    }
}
