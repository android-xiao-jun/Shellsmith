use std::io::{Cursor, Read};
use zeroize::Zeroizing;

use super::crypto;

type Result<T> = std::result::Result<T, String>;

const MSHD_MAGIC: &[u8; 4] = b"MSHD";
const MSHD_TRAILER_LEN: usize = 8;
const DEXB_NONCE_LEN: usize = 12;

const MAX_PAYLOAD_LEN: usize = 512 * 1024 * 1024;
const MAX_DEX_COUNT: u32 = 256;
const XOP_PVM2_SIDECAR_NAME: &str = "xop-pvm2.bin";

pub fn extract_from_dex_tail(dex_bytes: &[u8]) -> Result<&[u8]> {
    if dex_bytes.len() < MSHD_TRAILER_LEN {
        return Err("classes.dex 过短，不含 MSHD 数据".to_string());
    }

    let trailer_start = dex_bytes.len() - MSHD_TRAILER_LEN;
    if validate_trailer(dex_bytes, trailer_start).is_ok() {
        return extract_at(dex_bytes, trailer_start);
    }

    // 打包只更新 file_size 与校验和，标准 DEX 的 data_off + data_size 仍指向原末尾。
    // 头部仅作为定位提示；必须验证完整边界，后续仍对整个载荷认证。
    // ponytail: 仅加速 035～040 的标准小端头；容器 DEX 和旧布局继续扫描，不猜测新格式。
    if dex_bytes.len() >= 112
        && matches!(
            &dex_bytes[..8],
            b"dex\n035\0" | b"dex\n037\0" | b"dex\n038\0" | b"dex\n039\0" | b"dex\n040\0"
        )
        && dex_bytes[36..40] == 112u32.to_le_bytes()
        && dex_bytes[40..44] == 0x12345678u32.to_le_bytes()
    {
        let size = u32::from_le_bytes(dex_bytes[104..108].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(dex_bytes[108..112].try_into().unwrap()) as usize;
        if let Some(end) = offset.checked_add(size).filter(|end| *end >= 112) {
            if validate_trailer(dex_bytes, end).is_ok() {
                return extract_at(dex_bytes, end);
            }
        }
    }

    let found = dex_bytes
        .windows(4)
        .enumerate()
        .rfind(|(pos, window)| *window == MSHD_MAGIC && validate_trailer(dex_bytes, *pos).is_ok())
        .map(|(pos, _)| pos);

    let mshd_pos = found.ok_or_else(|| "classes.dex 末尾未找到有效 MSHD trailer".to_string())?;
    extract_at(dex_bytes, mshd_pos)
}

fn validate_trailer(dex_bytes: &[u8], mshd_pos: usize) -> Result<()> {
    let len_end = mshd_pos
        .checked_add(MSHD_TRAILER_LEN)
        .ok_or("MSHD header 偏移溢出")?;
    if len_end > dex_bytes.len() {
        return Err("MSHD header 越界".to_string());
    }
    if &dex_bytes[mshd_pos..mshd_pos + 4] != MSHD_MAGIC {
        return Err("magic 不匹配".to_string());
    }
    let payload_len = u32::from_le_bytes(
        dex_bytes[mshd_pos + 4..len_end]
            .try_into()
            .map_err(|_| "MSHD payload_len 字段解析失败".to_string())?,
    ) as usize;
    let payload_end = len_end
        .checked_add(payload_len)
        .ok_or("payload 长度溢出 usize")?;
    if payload_end != dex_bytes.len() {
        return Err(format!(
            "trailer 长度不一致: mshd_pos={} payload_len={} 期望文件末尾={} 实际={}",
            mshd_pos,
            payload_len,
            payload_end,
            dex_bytes.len()
        ));
    }
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(format!(
            "payload 长度 {} 超过上限 {}",
            payload_len, MAX_PAYLOAD_LEN
        ));
    }
    Ok(())
}

fn extract_at(dex_bytes: &[u8], mshd_pos: usize) -> Result<&[u8]> {
    let len_end = mshd_pos + MSHD_TRAILER_LEN;
    let payload_len = u32::from_le_bytes(
        dex_bytes[mshd_pos + 4..len_end]
            .try_into()
            .map_err(|_| "MSHD payload_len 字段提取失败".to_string())?,
    ) as usize;
    Ok(&dex_bytes[len_end..len_end + payload_len])
}

// 自管副本在成功、错误退出及 JNI 移交后清理；不覆盖 ART 或业务持有的数据。
pub struct ParsedPayload<'a> {
    pub expected_signature: String,
    pub ikm: Zeroizing<Vec<u8>>,
    pub nonce: [u8; DEXB_NONCE_LEN],
    pub ciphertext: &'a [u8],
    pub compression_layers: u8,
    pub aad: &'a [u8],
}

pub struct DecodedPayload {
    pub expected_signature: String,
    pub dex_files: Zeroizing<Vec<Vec<u8>>>,
    pub xop_pvm2: Option<(Vec<u8>, Zeroizing<[u8; 16]>)>,
    pub assets_pas2_key: Zeroizing<[u8; 16]>,
    pub native_so_key: Zeroizing<[u8; 16]>,
    pub route_assets_key: Zeroizing<[u8; 32]>,
}

#[cfg(test)]
pub fn parse_header<'a>(bin_data: &'a [u8], cert_fingerprint: &[u8]) -> Result<ParsedPayload<'a>> {
    parse_header_with_fetch(bin_data, cert_fingerprint, |_, _, _| {
        Err("BYOS_IKM_REQUIRED".into())
    })
}

pub fn parse_header_with_fetch<'a>(
    bin_data: &'a [u8],
    cert_fingerprint: &[u8],
    fetch: impl FnOnce(&str, &str, &str) -> Result<Vec<u8>>,
) -> Result<ParsedPayload<'a>> {
    if bin_data.len() < 12 {
        return Err(format!(
            "数据过短: {} 字节，至少需要 12 字节基础头部",
            bin_data.len()
        ));
    }

    if &bin_data[0..4] != b"DEXB" {
        return Err("无效的 magic，期望 DEXB".to_string());
    }

    let version = u32::from_le_bytes(
        bin_data[4..8]
            .try_into()
            .map_err(|_| "version 字段解析失败".to_string())?,
    );
    let dex_count = u32::from_le_bytes(
        bin_data[8..12]
            .try_into()
            .map_err(|_| "dex_count 字段解析失败".to_string())?,
    );
    if dex_count > MAX_DEX_COUNT {
        return Err(format!(
            "dex_count {} 超过上限 {}，数据可能损坏",
            dex_count, MAX_DEX_COUNT
        ));
    }

    match version {
        4 => Err("格式版本不支持，请重新加固".to_string()),
        5 => {
            if bin_data.len() < 13 {
                return Err("v5 数据过短：缺少签名长度".to_string());
            }
            let sig_len = bin_data[12] as usize;
            let sig_start = 13usize;
            let sig_end = sig_start
                .checked_add(sig_len)
                .ok_or_else(|| "签名长度溢出".to_string())?;
            let ikm_len_offset = sig_end;
            if ikm_len_offset >= bin_data.len() {
                return Err("数据过短：缺少 ikm_len 字段".to_string());
            }
            let ikm_len = bin_data[ikm_len_offset] as usize;
            let ikm_start = ikm_len_offset + 1;
            let ikm_end = ikm_start
                .checked_add(ikm_len)
                .ok_or_else(|| "IKM 长度溢出".to_string())?;
            let nonce_end = ikm_end
                .checked_add(DEXB_NONCE_LEN)
                .ok_or_else(|| "nonce 偏移溢出".to_string())?;

            if nonce_end > bin_data.len() {
                return Err(format!(
                    "数据过短: {} 字节，至少需要 {} 字节头部",
                    bin_data.len(),
                    nonce_end
                ));
            }

            let expected_signature = String::from_utf8(bin_data[sig_start..sig_end].to_vec())
                .map_err(|_| "v5 header 中的签名不是合法 UTF-8 字符串".to_string())?;
            let ikm = Zeroizing::new(bin_data[ikm_start..ikm_end].to_vec());
            let nonce: [u8; DEXB_NONCE_LEN] = bin_data[ikm_end..nonce_end]
                .try_into()
                .map_err(|_| "nonce 字段解析失败".to_string())?;

            Ok(ParsedPayload {
                expected_signature,
                ikm,
                nonce,
                ciphertext: &bin_data[nonce_end..],
                compression_layers: 1,
                aad: &[],
            })
        }
        6 => {
            if bin_data.len() < 17 {
                return Err("v6 数据过短：缺少 flags 或签名长度".to_string());
            }
            let flags = u32::from_le_bytes(
                bin_data[12..16]
                    .try_into()
                    .map_err(|_| "v6 flags 字段解析失败".to_string())?,
            );
            let compression_layers = match flags & 0xff {
                0 => 1,
                1..=3 => (flags & 0xff) as u8,
                value => return Err(format!("不支持的 DEXB 压缩层数: {value}")),
            };
            if flags & !0xff != 0 {
                return Err(format!("v6 flags 含未知位: 0x{flags:08x}"));
            }
            let sig_len = bin_data[16] as usize;
            let sig_start = 17usize;
            let sig_end = sig_start
                .checked_add(sig_len)
                .ok_or_else(|| "签名长度溢出".to_string())?;
            let build_id_end = sig_end
                .checked_add(16)
                .ok_or_else(|| "build_id 偏移溢出".to_string())?;
            let wrap_nonce_end = build_id_end
                .checked_add(DEXB_NONCE_LEN)
                .ok_or_else(|| "wrap nonce 偏移溢出".to_string())?;
            let wrapped_len_end = wrap_nonce_end
                .checked_add(2)
                .ok_or_else(|| "wrapped IKM 长度偏移溢出".to_string())?;
            if wrapped_len_end > bin_data.len() {
                return Err("v6 数据过短：缺少包裹 IKM 头部".to_string());
            }
            let wrapped_len = u16::from_le_bytes(
                bin_data[wrap_nonce_end..wrapped_len_end]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let wrapped_end = wrapped_len_end
                .checked_add(wrapped_len)
                .ok_or_else(|| "wrapped IKM 长度溢出".to_string())?;
            let nonce_end = wrapped_end
                .checked_add(DEXB_NONCE_LEN)
                .ok_or_else(|| "payload nonce 偏移溢出".to_string())?;
            if nonce_end > bin_data.len() {
                return Err("v6 数据过短：缺少加密 DEX 内容".to_string());
            }

            let expected_signature = String::from_utf8(bin_data[sig_start..sig_end].to_vec())
                .map_err(|_| "v6 header 中的签名不是合法 UTF-8 字符串".to_string())?;
            let build_id: [u8; 16] = bin_data[sig_end..build_id_end]
                .try_into()
                .map_err(|_| "build_id 字段解析失败".to_string())?;
            let wrap_nonce: [u8; DEXB_NONCE_LEN] = bin_data[build_id_end..wrap_nonce_end]
                .try_into()
                .map_err(|_| "wrap nonce 字段解析失败".to_string())?;
            let payload_nonce: [u8; DEXB_NONCE_LEN] =
                bin_data[wrapped_end..nonce_end]
                    .try_into()
                    .map_err(|_| "payload nonce 字段解析失败".to_string())?;
            let envelope_key =
                Zeroizing::new(crypto::derive_envelope_key(cert_fingerprint, &build_id));
            let ikm = Zeroizing::new(crypto::decrypt(
                &bin_data[wrapped_len_end..wrapped_end],
                &envelope_key,
                &wrap_nonce,
            )?);
            if ikm.is_empty() {
                return Err("v6 IKM 为空".to_string());
            }

            Ok(ParsedPayload {
                expected_signature,
                ikm,
                nonce: payload_nonce,
                ciphertext: &bin_data[nonce_end..],
                compression_layers,
                aad: &[],
            })
        }
        7 => {
            let mut position = 12usize;
            let mut take = |size: usize| -> Result<&'a [u8]> {
                let end = position.checked_add(size).ok_or("v7 头部溢出")?;
                let value = bin_data.get(position..end).ok_or("v7 头部截断")?;
                position = end;
                Ok(value)
            };
            let flags = u32::from_le_bytes(take(4)?.try_into().unwrap());
            if !(1..=3).contains(&flags) || dex_count == 0 {
                return Err("v7 计数或压缩标志无效".into());
            }
            let sig_len = take(1)?[0] as usize;
            let signature = std::str::from_utf8(take(sig_len)?).map_err(|_| "v7 签名格式无效")?;
            if signature.len() != 64
                || !signature.bytes().all(|b| b.is_ascii_hexdigit())
                || signature.as_bytes() != cert_fingerprint
            {
                return Err("v7 运行签名不匹配".into());
            }
            take(16)?; // build_id 作为认证头部的一部分保留。
            let token_len = u16::from_le_bytes(take(2)?.try_into().unwrap()) as usize;
            let token = std::str::from_utf8(take(token_len)?).map_err(|_| "v7 令牌格式无效")?;
            if token.is_empty()
                || token.len() > 256
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err("v7 令牌格式无效".into());
            }
            let url_len = u16::from_le_bytes(take(2)?.try_into().unwrap()) as usize;
            let url = std::str::from_utf8(take(url_len)?).map_err(|_| "v7 地址格式无效")?;
            if !url.starts_with("https://")
                || url.len() > 2048
                || url.bytes().any(|b| {
                    b.is_ascii_control() || b.is_ascii_whitespace() || b"@?#\\".contains(&b)
                })
            {
                return Err("v7 地址格式无效".into());
            }
            let nonce = take(12)?.try_into().unwrap();
            let ciphertext = bin_data.get(position..).ok_or("v7 密文截断")?;
            if ciphertext.len() < 16 {
                return Err("v7 密文截断".into());
            }
            let ikm = Zeroizing::new(fetch(url, token, signature)?);
            if ikm.len() != 32 {
                return Err("v7 IKM 长度无效".into());
            }
            Ok(ParsedPayload {
                expected_signature: signature.into(),
                ikm,
                nonce,
                ciphertext,
                compression_layers: flags as u8,
                aad: &bin_data[..position],
            })
        }
        _ => Err(format!("不支持的版本: {}，当前支持 v5/v6/v7", version)),
    }
}

#[cfg(test)]
pub fn parse_and_decompress_all(
    bin_data: &[u8],
    cert_fingerprint: &[u8],
) -> Result<(String, Vec<Vec<u8>>)> {
    let mut decoded = parse_and_decompress_payload(bin_data, cert_fingerprint)?;
    Ok((
        decoded.expected_signature,
        std::mem::take(&mut *decoded.dex_files),
    ))
}

#[cfg(test)]
pub fn parse_and_decompress_payload(
    bin_data: &[u8],
    cert_fingerprint: &[u8],
) -> Result<DecodedPayload> {
    parse_and_decompress_payload_with_fetch(bin_data, cert_fingerprint, |_, _, _| {
        Err("BYOS_IKM_REQUIRED".into())
    })
}

#[cfg(test)]
pub fn parse_and_decompress_payload_with_fetch(
    bin_data: &[u8],
    cert_fingerprint: &[u8],
    fetch: impl FnOnce(&str, &str, &str) -> Result<Vec<u8>>,
) -> Result<DecodedPayload> {
    let mut files = Zeroizing::new(Vec::new());
    let mut owned = Zeroizing::new(bin_data.to_vec());
    let mut decoded =
        visit_payload_with_fetch(&mut owned, cert_fingerprint, fetch, true, |_, bytes| {
            files.push(bytes.to_vec());
            Ok(())
        })?;
    decoded.dex_files = files;
    Ok(decoded)
}

/// 认证整个载荷后逐个移交 DEX，调用方不能发布尚未完整校验的临时文件。
pub fn visit_payload_with_fetch(
    bin_data: &mut [u8],
    cert_fingerprint: &[u8],
    fetch: impl FnOnce(&str, &str, &str) -> Result<Vec<u8>>,
    decode_dex: bool,
    visit: impl FnMut(usize, &[u8]) -> Result<()>,
) -> Result<DecodedPayload> {
    if bin_data.len() < 12 {
        return Err(format!(
            "数据过短: {} 字节，至少需要 12 字节基础头部",
            bin_data.len()
        ));
    }

    if &bin_data[0..4] != b"DEXB" {
        return Err("无效的 magic，期望 DEXB".to_string());
    }

    let version = u32::from_le_bytes(
        bin_data[4..8]
            .try_into()
            .map_err(|_| "version 字段解析失败".to_string())?,
    );
    let dex_count = u32::from_le_bytes(
        bin_data[8..12]
            .try_into()
            .map_err(|_| "dex_count 字段解析失败".to_string())?,
    );
    if dex_count > MAX_DEX_COUNT {
        return Err(format!(
            "dex_count {} 超过上限 {}，数据可能损坏",
            dex_count, MAX_DEX_COUNT
        ));
    }

    match version {
        4 => Err("格式版本不支持，请重新加固".to_string()),
        5..=7 => {
            let payload = parse_header_with_fetch(bin_data, cert_fingerprint, fetch)?;
            let key = Zeroizing::new(crypto::derive_key(
                &payload.ikm,
                &payload.nonce,
                cert_fingerprint,
            ));
            if !payload.expected_signature.is_empty()
                && payload.expected_signature.as_bytes() != cert_fingerprint
            {
                return Err("运行签名不匹配".into());
            }
            let xop_key =
                Zeroizing::new(crypto::derive_xop_pvm2_key(&payload.ikm, cert_fingerprint));
            let offset = bin_data.len() - payload.ciphertext.len();
            let aad_length = payload.aad.len();
            let nonce = payload.nonce;
            let layers = payload.compression_layers;
            let mut decoded = DecodedPayload {
                expected_signature: payload.expected_signature,
                dex_files: Zeroizing::new(Vec::new()),
                xop_pvm2: None,
                assets_pas2_key: Zeroizing::new(crypto::derive_assets_pas2_key(
                    &payload.ikm,
                    cert_fingerprint,
                )),
                native_so_key: Zeroizing::new(crypto::derive_native_so_key(
                    &payload.ikm,
                    cert_fingerprint,
                )),
                route_assets_key: Zeroizing::new(crypto::derive_route_assets_key(
                    &payload.ikm,
                    cert_fingerprint,
                )),
            };
            // 释放头部借用后，在 JNI 已拥有的缓冲内认证解密，避免再复制整个压缩载荷。
            let (header, ciphertext) = bin_data.split_at_mut(offset);
            let plaintext =
                crypto::decrypt_in_place(ciphertext, &key, &nonce, &header[..aad_length])?;
            decoded.xop_pvm2 = visit_entries(plaintext, dex_count, layers, decode_dex, visit)?
                .map(|code| (code, xop_key));
            Ok(decoded)
        }
        _ => Err(format!("不支持的版本: {}，当前支持 v5/v6/v7", version)),
    }
}

/// Cache hits still need a fresh process-local interpreter. Decrypt the authenticated
/// container, but only decompress the tiny PVM2 sidecar instead of every cached DEX.
type RuntimeSidecars = (
    String,
    Option<(Vec<u8>, Zeroizing<[u8; 16]>)>,
    Zeroizing<[u8; 16]>,
    Zeroizing<[u8; 16]>,
    Zeroizing<[u8; 32]>,
);

#[cfg(test)]
pub fn parse_xop_pvm2_payload(bin_data: &[u8], cert_fingerprint: &[u8]) -> Result<RuntimeSidecars> {
    let mut owned = Zeroizing::new(bin_data.to_vec());
    parse_xop_pvm2_payload_with_fetch(&mut owned, cert_fingerprint, |_, _, _| {
        Err("BYOS_IKM_REQUIRED".into())
    })
}

pub fn parse_xop_pvm2_payload_with_fetch(
    bin_data: &mut [u8],
    cert_fingerprint: &[u8],
    fetch: impl FnOnce(&str, &str, &str) -> Result<Vec<u8>>,
) -> Result<RuntimeSidecars> {
    let decoded =
        visit_payload_with_fetch(bin_data, cert_fingerprint, fetch, false, |_, _| Ok(()))?;
    Ok((
        decoded.expected_signature,
        decoded.xop_pvm2,
        decoded.assets_pas2_key,
        decoded.native_so_key,
        decoded.route_assets_key,
    ))
}

fn visit_entries(
    plaintext: &[u8],
    dex_count: u32,
    compression_layers: u8,
    decode_dex: bool,
    mut visit: impl FnMut(usize, &[u8]) -> Result<()>,
) -> Result<Option<Vec<u8>>> {
    if !(1..=3).contains(&compression_layers) {
        return Err(format!("不支持的 DEXB 压缩层数: {compression_layers}"));
    }
    let mut cursor = Cursor::new(plaintext);
    let mut metas = Vec::new();

    for _ in 0..dex_count {
        let pos = cursor.position() as usize;
        if pos >= plaintext.len() {
            return Err("解析 meta 时数据意外结束".to_string());
        }
        let name_len = plaintext[pos] as usize;
        cursor.set_position((pos + 1) as u64);

        let pos = cursor.position() as usize;
        if pos + name_len + 8 > plaintext.len() {
            return Err("meta 字段越界".to_string());
        }
        let name = String::from_utf8(plaintext[pos..pos + name_len].to_vec())
            .map_err(|_| "payload entry name is not UTF-8".to_string())?;
        cursor.set_position((pos + name_len) as u64);

        let pos = cursor.position() as usize;
        let compressed_size = u32::from_le_bytes(
            plaintext[pos..pos + 4]
                .try_into()
                .map_err(|_| "DEX meta compressed_size 字段解析失败".to_string())?,
        ) as usize;
        let original_size = u32::from_le_bytes(
            plaintext[pos + 4..pos + 8]
                .try_into()
                .map_err(|_| "DEX meta original_size 字段解析失败".to_string())?,
        ) as usize;
        cursor.set_position((pos + 8) as u64);

        metas.push((name, compressed_size, original_size));
    }

    let mut data_offset = cursor.position() as usize;
    let mut xop_pvm2 = None;
    let mut dex_index = 0;

    for (name, compressed_size, original_size) in metas {
        let end = data_offset
            .checked_add(compressed_size)
            .ok_or_else(|| "数据偏移溢出".to_string())?;
        if end > plaintext.len() {
            return Err(format!(
                "数据越界: offset={} compressed_size={} total={}",
                data_offset,
                compressed_size,
                plaintext.len()
            ));
        }

        if name == XOP_PVM2_SIDECAR_NAME {
            let decompressed = decompress_entry(
                &plaintext[data_offset..end],
                compression_layers,
                original_size,
            )?;
            if xop_pvm2.replace(decompressed).is_some() {
                return Err("重复的 Xop PVM2 载荷".to_string());
            }
        } else if name.ends_with(".dex") {
            if decode_dex {
                let dex = Zeroizing::new(decompress_entry(
                    &plaintext[data_offset..end],
                    compression_layers,
                    original_size,
                )?);
                visit(dex_index, &dex)?;
            }
            dex_index += 1;
        } else {
            return Err(format!("不支持的 DEXB entry: {name}"));
        }
        data_offset += compressed_size;
    }

    // 仅运行时恢复可使用独立 PVM2 容器；完整解包仍必须包含实际 DEX。
    if dex_index == 0 && (decode_dex || xop_pvm2.is_none()) {
        return Err("DEXB 不含 DEX entry".to_string());
    }
    Ok(xop_pvm2)
}

fn decompress_entry(data: &[u8], compression_layers: u8, original_size: usize) -> Result<Vec<u8>> {
    if original_size > MAX_PAYLOAD_LEN {
        return Err("DEXB entry 原始长度超过上限".into());
    }
    // 各压缩层以标准 Reader 串接，不同时保留每层完整解压结果。
    let mut reader: Box<dyn Read + '_> = Box::new(Cursor::new(data));
    for _ in 0..compression_layers {
        reader = Box::new(
            zstd::stream::read::Decoder::new(reader).map_err(|e| format!("Zstd 解压失败: {e}"))?,
        );
    }
    let mut decompressed = Zeroizing::new(Vec::new());
    reader
        .take(original_size as u64 + 1)
        .read_to_end(&mut decompressed)
        .map_err(|e| format!("Zstd 解压失败: {e}"))?;
    if decompressed.len() != original_size {
        return Err(format!(
            "解压后大小不匹配: 期望 {original_size}，实际 {}",
            decompressed.len()
        ));
    }
    Ok(std::mem::take(&mut *decompressed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 串联解压拒绝超额输出和声明长度溢出() {
        let expected = vec![3; 1024 * 1024];
        let mut compressed = expected.clone();
        for layers in 1..=3 {
            compressed = zstd::encode_all(compressed.as_slice(), 3).unwrap();
            assert_eq!(
                decompress_entry(&compressed, layers, expected.len()).unwrap(),
                expected
            );
            assert!(decompress_entry(&compressed, layers, 1).is_err());
        }
        assert!(decompress_entry(&[], 1, MAX_PAYLOAD_LEN + 1).is_err());
    }
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        ChaCha20Poly1305, Nonce,
    };

    fn build_plaintext_dex(name: &str, dex_data: &[u8]) -> Vec<u8> {
        build_plaintext_dex_with_layers(name, dex_data, 1)
    }

    fn build_plaintext_dex_with_layers(name: &str, dex_data: &[u8], layers: u8) -> Vec<u8> {
        let mut compressed = zstd::encode_all(dex_data, 1).unwrap();
        for _ in 1..layers {
            compressed = zstd::encode_all(&compressed[..], 1).unwrap();
        }
        let mut plaintext = Vec::new();
        plaintext.push(name.len() as u8);
        plaintext.extend_from_slice(name.as_bytes());
        plaintext.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        plaintext.extend_from_slice(&(dex_data.len() as u32).to_le_bytes());
        plaintext.extend_from_slice(&compressed);
        plaintext
    }

    fn build_plaintext_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let encoded: Vec<Vec<u8>> = entries
            .iter()
            .map(|(_, data)| zstd::encode_all(*data, 1).unwrap())
            .collect();
        let mut plaintext = Vec::new();
        for ((name, data), compressed) in entries.iter().zip(&encoded) {
            plaintext.push(name.len() as u8);
            plaintext.extend_from_slice(name.as_bytes());
            plaintext.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            plaintext.extend_from_slice(&(data.len() as u32).to_le_bytes());
        }
        for compressed in encoded {
            plaintext.extend_from_slice(&compressed);
        }
        plaintext
    }

    fn build_encrypted_payload(
        plaintext: &[u8],
        ikm: &[u8],
        nonce: [u8; DEXB_NONCE_LEN],
        fp: &[u8],
    ) -> Vec<u8> {
        let derived_key = crypto::derive_key(ikm, &nonce, fp);
        let cipher = ChaCha20Poly1305::new((&derived_key).into());
        cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .unwrap()
    }

    #[test]
    fn jni_handoff_fixture() {
        // v5 仅用于宿主 JNI 检查；不作为新发布产物格式。
        let signature = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        let ikm = [9u8; 32];
        let nonce = [7u8; DEXB_NONCE_LEN];
        let sizes = if std::env::var_os("SHELLSMITH_JNI_LARGE_DEX").is_some() {
            [20 * 1024 * 1024; 3]
        } else {
            [137, 65539, 1048579]
        };
        let data: Vec<Vec<u8>> = sizes
            .iter()
            .enumerate()
            .map(|(index, size)| (0..*size).map(|p| ((p * 31 + index) % 251) as u8).collect())
            .collect();
        let entries = [
            ("classes.dex", data[0].as_slice()),
            ("classes2.dex", data[1].as_slice()),
            ("classes3.dex", data[2].as_slice()),
        ];
        let plain = build_plaintext_entries(&entries);
        let encrypted = build_encrypted_payload(&plain, &ikm, nonce, signature.as_bytes());
        let mut bin = b"DEXB".to_vec();
        bin.extend_from_slice(&5u32.to_le_bytes());
        bin.extend_from_slice(&3u32.to_le_bytes());
        bin.push(signature.len() as u8);
        bin.extend_from_slice(signature.as_bytes());
        bin.push(ikm.len() as u8);
        bin.extend_from_slice(&ikm);
        bin.extend_from_slice(&nonce);
        bin.extend_from_slice(&encrypted);
        assert_eq!(
            parse_and_decompress_all(&bin, signature.as_bytes())
                .unwrap()
                .1,
            data
        );
        if let Some(path) = std::env::var_os("SHELLSMITH_JNI_DEX_FIXTURE") {
            let mut dex = b"DEX_STUB_CONTENT_".to_vec();
            dex.extend_from_slice(b"MSHD");
            dex.extend_from_slice(&(bin.len() as u32).to_le_bytes());
            dex.extend_from_slice(&bin);
            std::fs::write(path, dex).unwrap();
        }
    }

    #[test]
    fn magic_mismatch_returns_error() {
        let bad =
            b"BADD\x03\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        assert!(parse_and_decompress_all(bad, b"").is_err());
    }

    #[test]
    fn unsupported_version_returns_error() {
        let mut data = vec![0u8; 24];
        data[0..4].copy_from_slice(b"DEXB");
        data[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert!(parse_and_decompress_all(&data, b"").is_err());
    }

    #[test]
    fn too_short_returns_error() {
        assert!(parse_and_decompress_all(b"DEX", b"").is_err());
    }

    #[test]
    fn legacy_format_requires_reprotect() {
        let mut data = vec![0u8; 25];
        data[0..4].copy_from_slice(b"DEXB");
        data[4..8].copy_from_slice(&4u32.to_le_bytes());
        data[8..12].copy_from_slice(&1u32.to_le_bytes());
        let err = parse_and_decompress_all(&data, b"").unwrap_err();
        assert!(err.contains("重新加固"), "错误信息应提示重新加固: {}", err);
    }

    #[test]
    fn v5_roundtrip_with_signature_binding() {
        let ikm = b"random-ikm-32-bytes-for-testing!";
        let nonce = [3u8; DEXB_NONCE_LEN];
        let signature = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        let dex_data = b"dex-v5-content";
        let plaintext = build_plaintext_dex("classes.dex", dex_data);
        let ciphertext = build_encrypted_payload(&plaintext, ikm, nonce, signature.as_bytes());

        let mut bin = Vec::new();
        bin.extend_from_slice(b"DEXB");
        bin.extend_from_slice(&5u32.to_le_bytes());
        bin.extend_from_slice(&1u32.to_le_bytes());
        bin.push(signature.len() as u8);
        bin.extend_from_slice(signature.as_bytes());
        bin.push(ikm.len() as u8);
        bin.extend_from_slice(ikm);
        bin.extend_from_slice(&nonce);
        bin.extend_from_slice(&ciphertext);

        let header = parse_header(&bin, signature.as_bytes()).unwrap();
        assert_eq!(
            header.ciphertext.as_ptr(),
            bin[bin.len() - ciphertext.len()..].as_ptr()
        );
        for end in 0..bin.len() {
            assert!(parse_and_decompress_all(&bin[..end], signature.as_bytes()).is_err());
        }
        let (expected_sig, dex_files) =
            parse_and_decompress_all(&bin, signature.as_bytes()).unwrap();
        assert_eq!(expected_sig, signature);
        assert_eq!(dex_files, vec![dex_data.to_vec()]);
    }

    #[test]
    fn pvm2_sidecar_is_not_returned_as_a_dex() {
        let ikm = b"pvm2-sidecar-test-ikm";
        let nonce = [5u8; DEXB_NONCE_LEN];
        let signature = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        let plaintext = build_plaintext_entries(&[
            ("classes.dex", b"dex-data"),
            (XOP_PVM2_SIDECAR_NAME, b"code-bin"),
        ]);
        let ciphertext = build_encrypted_payload(&plaintext, ikm, nonce, signature.as_bytes());
        let mut bin = Vec::new();
        bin.extend_from_slice(b"DEXB");
        bin.extend_from_slice(&5u32.to_le_bytes());
        bin.extend_from_slice(&2u32.to_le_bytes());
        bin.push(signature.len() as u8);
        bin.extend_from_slice(signature.as_bytes());
        bin.push(ikm.len() as u8);
        bin.extend_from_slice(ikm);
        bin.extend_from_slice(&nonce);
        bin.extend_from_slice(&ciphertext);

        let decoded = parse_and_decompress_payload(&bin, signature.as_bytes()).unwrap();
        // 类型门禁：移除任何一处退出清理包装时，此检查必须无法编译。
        fn wipes_on_drop(_: &impl zeroize::ZeroizeOnDrop) {}
        wipes_on_drop(&parse_header(&bin, signature.as_bytes()).unwrap().ikm);
        wipes_on_drop(&decoded.dex_files);
        wipes_on_drop(&decoded.assets_pas2_key);
        wipes_on_drop(&decoded.native_so_key);
        wipes_on_drop(&decoded.route_assets_key);
        wipes_on_drop(&decoded.xop_pvm2.as_ref().unwrap().1);
        assert_eq!(*decoded.dex_files, [b"dex-data".to_vec()]);
        let (code, key) = decoded.xop_pvm2.unwrap();
        assert_eq!(code, b"code-bin");
        assert_eq!(*key, crypto::derive_xop_pvm2_key(ikm, signature.as_bytes()));

        let (expected, sidecar, assets_key, native_so_key, route_assets_key) =
            parse_xop_pvm2_payload(&bin, signature.as_bytes()).unwrap();
        wipes_on_drop(&sidecar.as_ref().unwrap().1);
        wipes_on_drop(&assets_key);
        wipes_on_drop(&native_so_key);
        wipes_on_drop(&route_assets_key);
        assert_eq!(expected, signature);
        assert_eq!(sidecar.unwrap().0, b"code-bin");
        assert_eq!(
            *assets_key,
            crypto::derive_assets_pas2_key(ikm, signature.as_bytes())
        );
        assert_eq!(
            *native_so_key,
            crypto::derive_native_so_key(ikm, signature.as_bytes())
        );
        assert_eq!(
            *route_assets_key,
            crypto::derive_route_assets_key(ikm, signature.as_bytes())
        );
        *bin.last_mut().unwrap() ^= 1;
        assert!(parse_and_decompress_payload(&bin, signature.as_bytes()).is_err());
        assert!(parse_xop_pvm2_payload(&bin, signature.as_bytes()).is_err());
    }

    #[test]
    fn v5_wrong_fingerprint_fails_decryption() {
        let ikm = b"random-ikm-32-bytes-for-testing!";
        let nonce = [4u8; DEXB_NONCE_LEN];
        let signature = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        let dex_data = b"content";
        let plaintext = build_plaintext_dex("classes.dex", dex_data);
        let ciphertext = build_encrypted_payload(&plaintext, ikm, nonce, signature.as_bytes());

        let mut bin = Vec::new();
        bin.extend_from_slice(b"DEXB");
        bin.extend_from_slice(&5u32.to_le_bytes());
        bin.extend_from_slice(&1u32.to_le_bytes());
        bin.push(signature.len() as u8);
        bin.extend_from_slice(signature.as_bytes());
        bin.push(ikm.len() as u8);
        bin.extend_from_slice(ikm);
        bin.extend_from_slice(&nonce);
        bin.extend_from_slice(&ciphertext);

        assert!(parse_and_decompress_all(&bin, b"WRONG_FINGERPRINT").is_err());
    }

    #[test]
    // 注意测试名只断言「头部不存放明文 IKM」，不代表机密性：包裹密钥的两个输入
    // 都取自包内公开材料，仅凭文件即可离线还原 IKM（见 docs/design/internals.md）。
    fn v6_头部不直接存放明文_ikm() {
        let ikm = b"random-ikm-32-bytes-for-testing!";
        let build_id = [7u8; 16];
        let wrap_nonce = [8u8; DEXB_NONCE_LEN];
        let payload_nonce = [9u8; DEXB_NONCE_LEN];
        let signature = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        let dex_data = b"dex-v6-content";
        let plaintext = build_plaintext_dex("classes.dex", dex_data);
        let ciphertext =
            build_encrypted_payload(&plaintext, ikm, payload_nonce, signature.as_bytes());
        let envelope_key = crypto::derive_envelope_key(signature.as_bytes(), &build_id);
        let wrapped_ikm = {
            let cipher = ChaCha20Poly1305::new((&envelope_key).into());
            cipher
                .encrypt(Nonce::from_slice(&wrap_nonce), ikm.as_ref())
                .unwrap()
        };

        let mut bin = Vec::new();
        bin.extend_from_slice(b"DEXB");
        bin.extend_from_slice(&6u32.to_le_bytes());
        bin.extend_from_slice(&1u32.to_le_bytes());
        bin.extend_from_slice(&0u32.to_le_bytes());
        bin.push(signature.len() as u8);
        bin.extend_from_slice(signature.as_bytes());
        bin.extend_from_slice(&build_id);
        bin.extend_from_slice(&wrap_nonce);
        bin.extend_from_slice(&(wrapped_ikm.len() as u16).to_le_bytes());
        bin.extend_from_slice(&wrapped_ikm);
        bin.extend_from_slice(&payload_nonce);
        bin.extend_from_slice(&ciphertext);

        assert!(!bin.windows(ikm.len()).any(|window| window == ikm));
        let header = parse_header(&bin, signature.as_bytes()).unwrap();
        assert_eq!(
            header.ciphertext.as_ptr(),
            bin[bin.len() - ciphertext.len()..].as_ptr()
        );
        for end in 0..bin.len() {
            assert!(parse_and_decompress_all(&bin[..end], signature.as_bytes()).is_err());
        }
        let (expected_sig, dex_files) =
            parse_and_decompress_all(&bin, signature.as_bytes()).unwrap();
        assert_eq!(expected_sig, signature);
        assert_eq!(dex_files, vec![dex_data.to_vec()]);
    }

    #[test]
    fn v6_multi_layer_compression_roundtrip() {
        for layers in 1..=3 {
            let ikm = b"random-ikm-32-bytes-for-testing!";
            let build_id = [17u8; 16];
            let wrap_nonce = [18u8; DEXB_NONCE_LEN];
            let payload_nonce = [19u8; DEXB_NONCE_LEN];
            let signature = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
            let dex_data = b"dex-v6-three-layer-content";
            let plaintext = build_plaintext_dex_with_layers("classes.dex", dex_data, layers);
            let ciphertext =
                build_encrypted_payload(&plaintext, ikm, payload_nonce, signature.as_bytes());
            let envelope_key = crypto::derive_envelope_key(signature.as_bytes(), &build_id);
            let wrapped_ikm = {
                let cipher = ChaCha20Poly1305::new((&envelope_key).into());
                cipher
                    .encrypt(Nonce::from_slice(&wrap_nonce), ikm.as_ref())
                    .unwrap()
            };

            let mut bin = Vec::new();
            bin.extend_from_slice(b"DEXB");
            bin.extend_from_slice(&6u32.to_le_bytes());
            bin.extend_from_slice(&1u32.to_le_bytes());
            bin.extend_from_slice(&(layers as u32).to_le_bytes());
            bin.push(signature.len() as u8);
            bin.extend_from_slice(signature.as_bytes());
            bin.extend_from_slice(&build_id);
            bin.extend_from_slice(&wrap_nonce);
            bin.extend_from_slice(&(wrapped_ikm.len() as u16).to_le_bytes());
            bin.extend_from_slice(&wrapped_ikm);
            bin.extend_from_slice(&payload_nonce);
            bin.extend_from_slice(&ciphertext);

            let (_, dex_files) = parse_and_decompress_all(&bin, signature.as_bytes()).unwrap();
            assert_eq!(dex_files, vec![dex_data.to_vec()]);
            *bin.last_mut().unwrap() ^= 1;
            assert!(parse_and_decompress_payload(&bin, signature.as_bytes()).is_err());
            assert!(parse_xop_pvm2_payload(&bin, signature.as_bytes()).is_err());
        }
    }

    #[test]
    fn extract_from_dex_tail_extracts_payload() {
        let payload = b"DEXB_FAKE_PAYLOAD";
        let payload_len = payload.len() as u32;
        let mut dex = b"DEX_STUB_CONTENT_".to_vec();
        dex.extend_from_slice(b"MSHD");
        dex.extend_from_slice(&payload_len.to_le_bytes());
        dex.extend_from_slice(payload);

        let extracted = extract_from_dex_tail(&dex).unwrap();
        assert_eq!(extracted, payload);
    }

    #[test]
    fn 标准头定位不受载荷内标记干扰且旧布局跳过无效标记() {
        let payload = b"DEXB-data-MSHD\x08\x00\x00\x00decoy!!!";
        let mut dex = vec![0u8; 128];
        dex[36..40].copy_from_slice(&112u32.to_le_bytes());
        dex[40..44].copy_from_slice(&0x12345678u32.to_le_bytes());
        dex[104..108].copy_from_slice(&16u32.to_le_bytes());
        dex[108..112].copy_from_slice(&112u32.to_le_bytes());
        dex.extend_from_slice(b"MSHD");
        dex.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        dex.extend_from_slice(payload);
        for magic in [
            b"dex\n035\0",
            b"dex\n037\0",
            b"dex\n038\0",
            b"dex\n039\0",
            b"dex\n040\0",
        ] {
            dex[..8].copy_from_slice(magic);
            // 后面的诱饵也满足长度，必须优先使用已验证的 DEX 数据边界。
            assert_eq!(extract_from_dex_tail(&dex).unwrap(), payload);
        }
        // 让诱饵长度无效；旧布局不能仅检查最后一个同名标记就失败。
        let decoy_length = 136 + payload.windows(4).position(|w| w == MSHD_MAGIC).unwrap() + 4;
        dex[decoy_length..decoy_length + 4].fill(0xff);
        let expected = dex[136..].to_vec();
        for field in [36, 40, 104, 108] {
            let mut broken = dex.clone();
            broken[field..field + 4].fill(0xff);
            assert_eq!(extract_from_dex_tail(&broken).unwrap(), expected);
        }
        for end in 0..dex.len() {
            assert!(extract_from_dex_tail(&dex[..end]).is_err());
        }
    }

    #[test]
    fn extract_from_dex_tail_no_magic_returns_error() {
        let dex = b"DEX_CONTENT_WITHOUT_MAGIC_AT_ALL____";
        assert!(extract_from_dex_tail(dex).is_err());
    }

    #[test]
    fn extract_from_dex_tail_overflow_payload_returns_error() {
        let mut dex = b"DEX_STUB_".to_vec();
        dex.extend_from_slice(b"MSHD");
        dex.extend_from_slice(&9999u32.to_le_bytes());
        assert!(extract_from_dex_tail(&dex).is_err());
    }
}
