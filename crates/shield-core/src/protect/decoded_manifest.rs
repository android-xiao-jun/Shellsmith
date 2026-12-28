//! 仅处理 Apktool 解码后、重新链接前的 XML 表示差异。
use anyhow::{ensure, Context, Result};
use quick_xml::{events::Event, Reader, Writer};
use std::{fs, io::Write, path::Path};

const ANDROID: &str = "http://schemas.android.com/apk/res/android";
const AUTO: &str = "http://schemas.android.com/apk/res-auto";

fn attributes(tag: &quick_xml::events::BytesStart<'_>) -> Result<Vec<(String, String)>> {
    tag.attributes()
        .map(|item| {
            let a = item?;
            Ok((
                std::str::from_utf8(a.key.as_ref())?.to_owned(),
                std::str::from_utf8(&a.value)?.to_owned(),
            ))
        })
        .collect()
}

fn root(xml: &str) -> Result<Vec<(String, String)>> {
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event()? {
            Event::Start(tag) | Event::Empty(tag) => {
                ensure!(tag.name().as_ref() == b"manifest", "缺少 manifest 根元素");
                return attributes(&tag);
            }
            Event::Eof => anyhow::bail!("清单为空"),
            _ => {}
        }
    }
}

fn prefix<'a>(attrs: &'a [(String, String)], uri: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find_map(|(key, value)| key.strip_prefix("xmlns:").filter(|_| value == uri))
}

fn normalize(xml: &str, attrs: &[(String, String)]) -> Result<Option<String>> {
    let alias = prefix(attrs, ANDROID).filter(|p| *p != "android");
    if alias.is_none() && !xml.contains("android:version=\"\\") {
        return Ok(None);
    }
    let declared = attrs
        .iter()
        .any(|(k, v)| k == "xmlns:android" && v == ANDROID);
    if alias.is_some() && !declared {
        ensure!(
            !attrs.iter().any(|(key, _)| key == "xmlns:android"),
            "Android 命名空间前缀冲突"
        );
    }
    let mut reader = Reader::from_str(xml);
    let mut writer = Writer::new(Vec::new());
    let mut first = true;
    let mut changed = false;
    loop {
        let mut event = reader.read_event()?;
        match &mut event {
            Event::Start(tag) | Event::Empty(tag) => {
                let feature = tag.name().as_ref() == b"uses-feature";
                let mut items = attributes(tag)?;
                let mut update = false;
                if first && alias.is_some() && !declared {
                    // 保留原别名，避免改变扩展元素上的限定名。
                    items.push(("xmlns:android".into(), ANDROID.into()));
                    update = true;
                }
                for (key, value) in &mut items {
                    if let Some(p) = alias {
                        if !first
                            && (key == "xmlns:android" || key.strip_prefix("xmlns:") == Some(p))
                        {
                            ensure!(value == ANDROID, "清单内存在冲突的命名空间重绑定");
                        }
                        if let Some((owner, local)) = key.split_once(':') {
                            if owner == p {
                                *key = format!("android:{local}");
                                update = true;
                            }
                        }
                    }
                    if feature && key == "android:version" {
                        if let Some(n) = value.strip_prefix('\\') {
                            if n.parse::<u32>().is_ok()
                                || n.strip_prefix("0x")
                                    .is_some_and(|h| u32::from_str_radix(h, 16).is_ok())
                            {
                                value.remove(0);
                                update = true;
                            }
                        }
                    }
                }
                if update {
                    changed = true;
                    tag.clear_attributes();
                    for (key, value) in items {
                        // 已经转义的属性内容不再次转义。
                        tag.push_attribute((
                            key.as_bytes(),
                            value.replace('"', "&quot;").as_bytes(),
                        ));
                    }
                }
                first = false;
            }
            Event::Eof => break,
            _ => {}
        }
        writer.write_event(event)?;
    }
    Ok(changed
        .then(|| String::from_utf8(writer.into_inner()))
        .transpose()?)
}

// 资源裁剪可能移除根元素引用的自定义属性。仅使用第二次解析确认的原 ID，
// 不删除属性，不生成新编号，不覆盖已有资源或不相关的名称。
pub(crate) fn prepare(dir: &Path, resolve: impl FnOnce() -> Result<String>) -> Result<()> {
    let path = dir.join("AndroidManifest.xml");
    let xml = fs::read_to_string(&path)?;
    let attrs = root(&xml)?;
    if let Some(normalized) = normalize(&xml, &attrs)? {
        fs::write(&path, normalized)?;
    }
    let Some(ns) = prefix(&attrs, AUTO) else {
        return Ok(());
    };
    let values = dir.join("res/values");
    let public = values.join("public.xml");
    if !public.is_file() {
        return Ok(());
    }
    let declarations = fs::read_to_string(public)?;
    let mut missing = Vec::new();
    for (idx, (k, _)) in attrs.iter().enumerate() {
        if let Some((owner, name)) = k.split_once(':') {
            if owner == ns && !declarations.contains(&format!("type=\"attr\" name=\"{name}\"")) {
                missing.push((idx, name));
            }
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    let resolved = root(&resolve()?)?;
    ensure!(
        resolved.len() == attrs.len()
            && attrs
                .iter()
                .zip(&resolved)
                .enumerate()
                .all(|(i, (old, new))| {
                    old.1 == new.1 && (old.0 == new.0 || missing.iter().any(|(idx, _)| i == *idx))
                }),
        "再次解析时清单根属性发生变化"
    );
    let marker = format!("{ns}:APKTOOL_DUMMY_0x");
    let mut definitions = String::from("<resources>\n");
    for (idx, name) in missing {
        ensure!(
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "自定义属性名称无效"
        );
        let key = &resolved[idx].0;
        let id = key
            .strip_prefix(&marker)
            .context("无法确认自定义属性的原资源编号")?;
        ensure!(
            !attrs.iter().any(|(k, _)| k == key)
                && id.len() == 8
                && id.starts_with("7f")
                && id.bytes().all(|b| b.is_ascii_hexdigit())
                && !declarations.contains(&format!("id=\"0x{id}\""))
                && !definitions.contains(&format!("id=\"0x{id}\"")),
            "自定义属性的资源编号不唯一或无效"
        );
        definitions.push_str(&format!(
            "<attr name=\"{name}\"/><public type=\"attr\" name=\"{name}\" id=\"0x{id}\"/>\n"
        ));
    }
    definitions.push_str("</resources>");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(values.join("shellsmith_manifest_attrs.xml"))?
        .write_all(definitions.as_bytes())?;
    Ok(())
}

/// 只读取应用级的模型包名，组件元数据和资源引用都不能作为模型前缀。
pub(crate) fn sugar_domain(xml: &str) -> Result<Option<String>> {
    if !xml.contains("DOMAIN_PACKAGE_NAME") {
        return Ok(None);
    }
    let mut reader = Reader::from_str(xml);
    let mut depth = 0;
    let mut application = false;
    let mut domain = None;
    let mut database = false;
    loop {
        let event = reader.read_event()?;
        match &event {
            Event::Start(tag) | Event::Empty(tag) => {
                if depth == 1 {
                    application = tag.name().as_ref() == b"application";
                } else if depth == 2 && application && tag.name().as_ref() == b"meta-data" {
                    let attrs = attributes(tag)?;
                    let get = |key: &str| {
                        attrs
                            .iter()
                            .find(|(k, _)| k == key)
                            .map(|(_, v)| v.as_str())
                    };
                    match get("android:name") {
                        Some("DATABASE") => database = true,
                        Some("DOMAIN_PACKAGE_NAME") => {
                            domain = get("android:value").map(str::to_owned)
                        }
                        _ => {}
                    }
                }
                if matches!(event, Event::Start(_)) {
                    depth += 1;
                }
            }
            Event::End(_) => depth -= 1,
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(domain.filter(|s| {
        database
            && s.split('.').all(|part| {
                !part.is_empty()
                    && !part.as_bytes()[0].is_ascii_digit()
                    && part.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
            })
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 只为应用声明的模型包创建索引() {
        let xml = r#"<manifest><application><meta-data android:name="DATABASE" android:value="a.db"/>
            <meta-data android:name="DOMAIN_PACKAGE_NAME" android:value="example.orm"/>
            <activity><meta-data android:name="DOMAIN_PACKAGE_NAME" android:value="other"/></activity>
            </application></manifest>"#;
        assert_eq!(sugar_domain(xml).unwrap().as_deref(), Some("example.orm"));
        for invalid in ["@string/models", "", "example..db", "2bad", "app/foo"] {
            assert_eq!(
                sugar_domain(&xml.replace("example.orm", invalid)).unwrap(),
                None
            );
        }
        assert_eq!(
            sugar_domain(&xml.replace("DATABASE", "other")).unwrap(),
            None
        );
    }

    #[test]
    fn 只改属性前缀和功能版本数字() {
        let xml = format!(
            r#"<manifest xmlns:a="{ANDROID}" package="a.b">
        <uses-feature a:version="\0x400003"/><uses-feature a:version="\1"/>
        <uses-feature a:version="\text"/><application a:name="a.b.App" a:label="a:test &amp; ok"/>
        </manifest>"#
        );
        let output = normalize(&xml, &root(&xml).unwrap()).unwrap().unwrap();
        assert!(output.contains(r#"android:name="a.b.App" android:label="a:test &amp; ok""#));
        assert!(output.contains(r#"android:version="0x400003""#));
        assert!(output.contains(r#"android:version="1""#));
        assert!(output.contains(r#"android:version="\text""#));
        assert!(normalize(&output, &root(&output).unwrap())
            .unwrap()
            .is_none());
    }

    #[test]
    fn 拒绝覆盖其他命名空间() {
        let xml = format!(r#"<manifest xmlns:a="{ANDROID}" xmlns:android="urn:custom"/>"#);
        assert!(normalize(&xml, &root(&xml).unwrap()).is_err());
    }

    #[test]
    fn 自定义属性只能使用唯一且未占用的原编号() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let values = dir.join("res/values");
        fs::create_dir_all(&values).unwrap();
        let path = dir.join("AndroidManifest.xml");
        let xml = format!(r#"<manifest xmlns:ext="{AUTO}" ext:leaf="&#127811;"/>"#);
        fs::write(&path, &xml).unwrap();
        let decl = values.join("public.xml");
        fs::write(
            &decl,
            r#"<public type="attr" name="other" id="0x7f040461"/>"#,
        )
        .unwrap();
        let alt = xml.replace("ext:leaf", "ext:APKTOOL_DUMMY_0x7f040461");
        assert!(prepare(dir, || Ok(alt.clone())).is_err());
        fs::write(&decl, "<resources/>").unwrap();
        assert!(prepare(dir, || Ok(alt.replace("&#127811;", "x"))).is_err());
        assert!(prepare(dir, || Ok(
            alt.replace("/>", r#" ext:APKTOOL_DUMMY_0x7f040462="&#127811;"/>"#)
        ))
        .is_err());
        fs::write(&path, xml.replace("/>", r#" package="&#127811;"/>"#)).unwrap();
        let reordered = alt.replace(" ext:", r#" package="&#127811;" ext:"#);
        assert!(prepare(dir, || Ok(reordered)).is_err());
        fs::write(&path, &xml).unwrap();
        prepare(dir, || Ok(alt.clone())).unwrap();
        let saved = fs::read_to_string(values.join("shellsmith_manifest_attrs.xml")).unwrap();
        assert!(saved.contains(r#"name="leaf" id="0x7f040461""#));
        assert_eq!(fs::read_to_string(path).unwrap(), xml);
        assert!(prepare(dir, || Ok(alt)).is_err());
    }
}
