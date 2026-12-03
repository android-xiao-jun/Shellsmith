use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, String>;

const MAX_KEY_TABLE_BYTES: usize = 1024 * 1024;
const MAX_KEYS: usize = 4096;
const REGION_DOMAIN: &[u8] = b"mocika-shield/native-so/region/v2";

static WRAP_KEY: Mutex<Option<Zeroizing<[u8; 16]>>> = Mutex::new(None);
type SoKeys = BTreeMap<String, (Zeroizing<[u8; 16]>, Vec<[u8; 32]>)>;
static SO_KEYS: OnceLock<Mutex<SoKeys>> = OnceLock::new();
static FUNCTION_GRANULAR: Mutex<bool> = Mutex::new(false);

/// PSO4 起按区域派生 ChaCha20 子密钥；旧表继续按 RC4 读取。
#[derive(Clone, Copy, PartialEq, Eq)]
enum CipherMode {
    Rc4,
    ChaCha20Region,
}

static CIPHER_MODE: Mutex<CipherMode> = Mutex::new(CipherMode::Rc4);

extern "C" {
    fn mocika_aes128_gcm_decrypt(
        key: *const u8,
        key_len: usize,
        data: *const u8,
        data_len: usize,
        output: *mut u8,
        output_len: usize,
    ) -> bool;
}

fn keys() -> &'static Mutex<SoKeys> {
    SO_KEYS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn initialize_wrap_key(key: [u8; 16]) -> Result<()> {
    let key = Zeroizing::new(key);
    let mut state = WRAP_KEY.lock().map_err(|_| "N01".to_string())?;
    if super::xop_pvm2::is_blocked() {
        return Err("S01".into());
    }
    *state = Some(key);
    keys().lock().map_err(|_| "N02".to_string())?.clear();
    *CIPHER_MODE
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = CipherMode::Rc4;
    Ok(())
}

pub fn clear() {
    WRAP_KEY
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take();
    keys()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clear();
    *CIPHER_MODE
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = CipherMode::Rc4;
}

/// 缓存清单绑定构建密钥与版本/ABI/密钥表目录；摘要本身不能充当可信来源。
pub fn cache_tag(root: &str, manifest: &[u8]) -> Result<[u8; 32]> {
    use hkdf::hmac::{Hmac, Mac};
    if !root.starts_with("mn-")
        || root.len() > 128
        || !root
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || manifest.len() > MAX_KEY_TABLE_BYTES
    {
        return Err("N94".into());
    }
    let key = WRAP_KEY
        .lock()
        .map_err(|_| "N01")?
        .as_ref()
        .cloned()
        .ok_or("N05")?;
    let mut derived = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"mocika-shield/native-so-cache/v1"), &key[..])
        .expand(b"manifest-hmac", &mut derived[..])
        .map_err(|_| "N94")?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&derived[..]).map_err(|_| "N94")?;
    mac.update(b"NSC1\0");
    mac.update(&(root.len() as u32).to_le_bytes());
    mac.update(root.as_bytes());
    mac.update(manifest);
    Ok(mac.finalize().into_bytes().into())
}

pub fn load_key_table(blob: &[u8]) -> Result<Vec<String>> {
    if blob.len() > MAX_KEY_TABLE_BYTES || blob.len() < 4 + 12 + 16 + 4 {
        return Err("N03".to_string());
    }
    let version = match &blob[..4] {
        b"PSOK" => 0u8,
        b"PSO2" => 2,
        b"PSO3" => 3,
        b"PSO4" => 4,
        _ => return Err("N03".to_string()),
    };
    let integrity = version >= 3;
    let function_granular = version >= 2;
    let wrap_key = WRAP_KEY
        .lock()
        .map_err(|_| "N04".to_string())?
        .as_ref()
        .cloned()
        .ok_or_else(|| "N05".to_string())?;
    let encrypted = &blob[4..];
    let mut plain = Zeroizing::new(vec![0u8; encrypted.len() - 28]);
    let ok = unsafe {
        mocika_aes128_gcm_decrypt(
            wrap_key.as_ptr(),
            wrap_key.len(),
            encrypted.as_ptr(),
            encrypted.len(),
            plain.as_mut_ptr(),
            plain.len(),
        )
    };
    if !ok {
        return Err("N06".to_string());
    }
    let records = if integrity {
        let expected = if version == 4 { b"PSO4" } else { b"PSO3" };
        if plain.get(..4) != Some(&expected[..]) {
            return Err("N83".into());
        }
        &plain[4..]
    } else {
        &plain[..]
    };
    let parsed = parse_key_table(records, integrity)?;
    let names = parsed.keys().cloned().collect::<Vec<_>>();
    let mut state = keys().lock().map_err(|_| "N07".to_string())?;
    if super::xop_pvm2::is_blocked() {
        return Err("S01".into());
    }
    *state = parsed;
    *FUNCTION_GRANULAR.lock().map_err(|_| "N60".to_string())? = function_granular;
    *CIPHER_MODE.lock().map_err(|_| "N86".to_string())? = if version == 4 {
        CipherMode::ChaCha20Region
    } else {
        CipherMode::Rc4
    };
    Ok(names)
}

fn parse_key_table(plain: &[u8], integrity: bool) -> Result<SoKeys> {
    if plain.len() < 4 {
        return Err("N08".to_string());
    }
    let count = u32::from_le_bytes(plain[..4].try_into().map_err(|_| "N09")?) as usize;
    if count == 0 || count > MAX_KEYS || count > (plain.len() - 4) / 18 {
        return Err("N10".to_string());
    }
    let mut cursor = 4usize;
    let mut parsed = BTreeMap::new();
    for _ in 0..count {
        let name_len_end = cursor.checked_add(2).ok_or("N11")?;
        if name_len_end > plain.len() {
            return Err("N12".to_string());
        }
        let name_len = u16::from_le_bytes(plain[cursor..name_len_end].try_into().unwrap()) as usize;
        cursor = name_len_end;
        let name_end = cursor.checked_add(name_len).ok_or("N13")?;
        let key_end = name_end.checked_add(16).ok_or("N14")?;
        if name_len == 0 || name_len > 255 || key_end > plain.len() {
            return Err("N15".to_string());
        }
        let name = std::str::from_utf8(&plain[cursor..name_end])
            .map_err(|_| "N16".to_string())?
            .to_string();
        if !safe_basename(&name) {
            return Err("N17".to_string());
        }
        let key = Zeroizing::new(plain[name_end..key_end].try_into().unwrap());
        cursor = key_end;
        let mut hashes = Vec::new();
        if integrity {
            let count = read_u16(plain, cursor)? as usize;
            cursor += 2;
            if count == 0 || count > 64 {
                return Err("N83".into());
            }
            let end = cursor.checked_add(count * 32).ok_or("N83")?;
            for hash in plain.get(cursor..end).ok_or("N83")?.chunks_exact(32) {
                hashes.push(hash.try_into().unwrap());
            }
            cursor = end;
        }
        if parsed.insert(name, (key, hashes)).is_some() {
            return Err("N18".to_string());
        }
    }
    if cursor != plain.len() {
        return Err("N19".to_string());
    }
    Ok(parsed)
}

fn safe_basename(name: &str) -> bool {
    name.starts_with("lib")
        && name.ends_with(".so")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+'))
}

pub fn decrypt_so(name: &str, encrypted: &[u8]) -> Result<Vec<u8>> {
    if !safe_basename(name) {
        return Err("N20".to_string());
    }
    let (key, hashes) = keys()
        .lock()
        .map_err(|_| "N21".to_string())?
        .get(name)
        .cloned()
        .ok_or_else(|| "N22".to_string())?;
    // 新表的摘要由 GCM 认证，匹配整份密文后才允许解析和解密。
    if !hashes.is_empty() && !hashes.contains(&Sha256::digest(encrypted).into()) {
        return Err("N84".into());
    }
    if !*FUNCTION_GRANULAR.lock().map_err(|_| "N61".to_string())? {
        return decrypt_elf_text(encrypted, &key);
    }
    let cipher = *CIPHER_MODE.lock().map_err(|_| "N86".to_string())?;
    match cipher {
        CipherMode::ChaCha20Region => decrypt_elf_functions_chacha20(name, encrypted, &key),
        CipherMode::Rc4 => decrypt_elf_functions_rc4(encrypted, &key),
    }
}

/// 旧 PSO2/PSO3 表：每个区域都从 RC4 密钥流起点重新开始，仅为兼容旧产物保留。
fn decrypt_elf_functions_rc4(encrypted: &[u8], key: &[u8; 16]) -> Result<Vec<u8>> {
    let ranges = elf_function_ranges(encrypted)?;
    if ranges.is_empty() {
        return Err("N62".to_string());
    }
    let mut output = encrypted.to_vec();
    for (offset, size) in ranges {
        let end = offset.checked_add(size).ok_or("N63")?;
        rc4_xor(key, output.get_mut(offset..end).ok_or("N64")?);
    }
    Ok(output)
}

/// PSO4：每个区域用独立的 HKDF-SHA256 子密钥和 ChaCha20 计数器 0，绝不复用密钥流。
fn decrypt_elf_functions_chacha20(name: &str, encrypted: &[u8], key: &[u8; 16]) -> Result<Vec<u8>> {
    let ranges = elf_function_ranges(encrypted)?;
    if ranges.is_empty() {
        return Err("N62".to_string());
    }
    let class = *encrypted.get(4).ok_or("N24")?;
    let machine = read_u16(encrypted, 18)?;
    let mut output = encrypted.to_vec();
    for (offset, size) in ranges {
        let end = offset.checked_add(size).ok_or("N63")?;
        let region_key = derive_region_key(key, name, class, machine, offset, size)?;
        let region = output.get_mut(offset..end).ok_or("N64")?;
        let mut cipher = ChaCha20::new((&*region_key).into(), (&[0u8; 12]).into());
        cipher.apply_keystream(region);
    }
    Ok(output)
}

/// 必须与 Java {@code CryptoUtils.deriveSoRegionKey} 的 info 编码逐字节一致。
fn derive_region_key(
    master: &[u8; 16],
    name: &str,
    class: u8,
    machine: u16,
    offset: usize,
    size: usize,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(REGION_DOMAIN.len() + name.len() + 21);
    info.extend_from_slice(REGION_DOMAIN);
    info.push(0);
    info.extend_from_slice(name.as_bytes());
    info.push(class);
    info.extend_from_slice(&machine.to_le_bytes());
    info.extend_from_slice(&u64::try_from(offset).map_err(|_| "N85")?.to_le_bytes());
    info.extend_from_slice(&u64::try_from(size).map_err(|_| "N85")?.to_le_bytes());
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *key).map_err(|_| "N85".to_string())?;
    Ok(key)
}

fn decrypt_elf_text(encrypted: &[u8], key: &[u8; 16]) -> Result<Vec<u8>> {
    let (offset, size) = elf_text_range(encrypted)?;
    let end = offset.checked_add(size).ok_or("N23")?;
    let mut output = encrypted.to_vec();
    rc4_xor(key, &mut output[offset..end]);
    Ok(output)
}

fn elf_text_range(data: &[u8]) -> Result<(usize, usize)> {
    let (_, offset, size) = elf_text_info(data)?;
    Ok((offset, size))
}

fn elf_text_info(data: &[u8]) -> Result<(u64, usize, usize)> {
    if data.len() < 64 || &data[..4] != b"\x7fELF" || data[5] != 1 {
        return Err("N24".to_string());
    }
    let (shoff, shentsize, shnum, shstrndx, offset_field, size_field) = match data[4] {
        1 => (
            read_u32(data, 32)? as usize,
            read_u16(data, 46)? as usize,
            read_u16(data, 48)? as usize,
            read_u16(data, 50)? as usize,
            16usize,
            20usize,
        ),
        2 => (
            usize::try_from(read_u64(data, 40)?).map_err(|_| "N25")?,
            read_u16(data, 58)? as usize,
            read_u16(data, 60)? as usize,
            read_u16(data, 62)? as usize,
            24usize,
            32usize,
        ),
        _ => return Err("N26".to_string()),
    };
    let minimum = if data[4] == 1 { 40 } else { 64 };
    if shentsize < minimum || shnum == 0 || shstrndx >= shnum {
        return Err("N27".to_string());
    }
    let table_end = shoff
        .checked_add(shentsize.checked_mul(shnum).ok_or("N28")?)
        .ok_or("N29")?;
    if table_end > data.len() {
        return Err("N30".to_string());
    }
    let str_header = shoff + shentsize * shstrndx;
    let str_offset = read_word(data, str_header + offset_field, data[4])?;
    let str_size = read_word(data, str_header + size_field, data[4])?;
    let str_end = str_offset.checked_add(str_size).ok_or("N31")?;
    if str_end > data.len() {
        return Err("N32".to_string());
    }
    for index in 0..shnum {
        let header = shoff + shentsize * index;
        let name_offset = read_u32(data, header)? as usize;
        if name_offset >= str_size {
            continue;
        }
        let name_start = str_offset + name_offset;
        let relative_end = data[name_start..str_end]
            .iter()
            .position(|byte| *byte == 0)
            .ok_or("N33")?;
        if &data[name_start..name_start + relative_end] == b".text" {
            let offset = read_word(data, header + offset_field, data[4])?;
            let size = read_word(data, header + size_field, data[4])?;
            if size == 0 || !matches!(offset.checked_add(size), Some(end) if end <= data.len()) {
                return Err("N34".to_string());
            }
            let address = read_word(data, header + if data[4] == 1 { 12 } else { 16 }, data[4])?;
            return Ok((address as u64, offset, size));
        }
    }
    Err("N35".to_string())
}

fn elf_function_ranges(data: &[u8]) -> Result<Vec<(usize, usize)>> {
    let (text_address, text_offset, text_size) = elf_text_info(data)?;
    let text_end = text_address
        .checked_add(u64::try_from(text_size).map_err(|_| "N65")?)
        .ok_or("N66")?;
    let class = data[4];
    let (shoff, shentsize, shnum) = match class {
        1 => (
            read_u32(data, 32)? as usize,
            read_u16(data, 46)? as usize,
            read_u16(data, 48)? as usize,
        ),
        2 => (
            usize::try_from(read_u64(data, 40)?).map_err(|_| "N67")?,
            read_u16(data, 58)? as usize,
            read_u16(data, 60)? as usize,
        ),
        _ => return Err("N68".to_string()),
    };
    let mut ranges = Vec::new();
    for index in 0..shnum {
        let header = shoff
            .checked_add(shentsize.checked_mul(index).ok_or("N69")?)
            .ok_or("N70")?;
        let section_type = read_u32(data, header + 4)?;
        if section_type != 2 && section_type != 11 {
            continue;
        }
        let (offset_field, size_field, entsize_field, default_entry) = if class == 1 {
            (16usize, 20usize, 36usize, 16usize)
        } else {
            (24usize, 32usize, 56usize, 24usize)
        };
        let table_offset = read_word(data, header + offset_field, class)?;
        let table_size = read_word(data, header + size_field, class)?;
        let mut entry_size = read_word(data, header + entsize_field, class)?;
        if entry_size == 0 {
            entry_size = default_entry;
        }
        if entry_size < default_entry || table_size % entry_size != 0 {
            return Err("N71".to_string());
        }
        let table_end = table_offset.checked_add(table_size).ok_or("N72")?;
        if table_end > data.len() {
            return Err("N73".to_string());
        }
        let mut cursor = table_offset;
        while cursor < table_end {
            let (info, value, size, shndx) = if class == 1 {
                (
                    *data.get(cursor + 12).ok_or("N74")?,
                    read_u32(data, cursor + 4)? as u64,
                    read_u32(data, cursor + 8)? as u64,
                    read_u16(data, cursor + 14)?,
                )
            } else {
                (
                    *data.get(cursor + 4).ok_or("N75")?,
                    read_u64(data, cursor + 8)?,
                    read_u64(data, cursor + 16)?,
                    read_u16(data, cursor + 6)?,
                )
            };
            let value = value & !1;
            let end = value.checked_add(size).ok_or("N76")?;
            if info & 0x0f == 2
                && shndx != 0
                && size > 0
                && value >= text_address
                && end <= text_end
            {
                let relative = usize::try_from(value - text_address).map_err(|_| "N77")?;
                let offset = text_offset.checked_add(relative).ok_or("N78")?;
                let size = usize::try_from(size).map_err(|_| "N79")?;
                if matches!(offset.checked_add(size), Some(end) if end <= data.len()) {
                    ranges.push((offset, size));
                }
            }
            cursor = cursor.checked_add(entry_size).ok_or("N80")?;
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (offset, size) in ranges {
        if let Some((previous_offset, previous_size)) = merged.last_mut() {
            let previous_end = previous_offset.checked_add(*previous_size).ok_or("N81")?;
            if offset <= previous_end {
                let end = offset.checked_add(size).ok_or("N82")?;
                *previous_size = previous_end.max(end) - *previous_offset;
                continue;
            }
        }
        merged.push((offset, size));
    }
    Ok(merged)
}

fn read_word(data: &[u8], offset: usize, class: u8) -> Result<usize> {
    if class == 1 {
        Ok(read_u32(data, offset)? as usize)
    } else {
        usize::try_from(read_u64(data, offset)?).map_err(|_| "N36".to_string())
    }
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16> {
    let end = offset.checked_add(2).ok_or("N37")?;
    Ok(u16::from_le_bytes(
        data.get(offset..end).ok_or("N38")?.try_into().unwrap(),
    ))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32> {
    let end = offset.checked_add(4).ok_or("N39")?;
    Ok(u32::from_le_bytes(
        data.get(offset..end).ok_or("N40")?.try_into().unwrap(),
    ))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64> {
    let end = offset.checked_add(8).ok_or("N41")?;
    Ok(u64::from_le_bytes(
        data.get(offset..end).ok_or("N42")?.try_into().unwrap(),
    ))
}

fn rc4_xor(key: &[u8], data: &mut [u8]) {
    let mut state = Zeroizing::new([0u8; 256]);
    for (index, value) in state.iter_mut().enumerate() {
        *value = index as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + state[i] as usize + key[i % key.len()] as usize) & 0xff;
        state.swap(i, j);
    }
    let mut i = 0usize;
    j = 0;
    for byte in data {
        i = (i + 1) & 0xff;
        j = (j + state[i] as usize) & 0xff;
        state.swap(i, j);
        *byte ^= state[(state[i] as usize + state[j] as usize) & 0xff];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn 缓存清单认证绑定内容目录与密钥并拒绝越界() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let root = "mn-123-arm64-v8a-0123456789abcdef";
        let body = b"abcd libtest.so\n";
        initialize_wrap_key([0x31; 16]).unwrap();
        let expected = "ed7f8bf7d5197318c27324e4c4d62e3f36a9646235ebb3403fb67586e3c647fa";
        let tag = cache_tag(root, body).unwrap();
        // 固定向量由 Python 标准库独立计算 HKDF 与 HMAC。
        assert_eq!(
            tag.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            expected
        );
        assert_ne!(tag, cache_tag(root, b"abce libtest.so\n").unwrap());
        assert_ne!(
            tag,
            cache_tag("mn-123-armeabi-v7a-0123456789abcdef", body).unwrap()
        );
        assert_ne!(
            tag,
            cache_tag("mn-124-arm64-v8a-0123456789abcdef", body).unwrap()
        );
        assert!(cache_tag("../cache", body).is_err());
        assert!(cache_tag(root, &vec![0; MAX_KEY_TABLE_BYTES + 1]).is_err());
        initialize_wrap_key([0x32; 16]).unwrap();
        assert_ne!(tag, cache_tag(root, body).unwrap());
        clear();
        assert_eq!(cache_tag(root, body).unwrap_err(), "N05");
    }

    #[test]
    fn 清理封装密钥和库密钥但不破坏在途副本() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        initialize_wrap_key([0xa5; 16]).unwrap();
        keys().lock().unwrap().insert(
            "libtest.so".into(),
            (Zeroizing::new([0x5a; 16]), Vec::new()),
        );
        let snapshot = keys().lock().unwrap()["libtest.so"].clone();
        fn wipes_on_drop(_: &impl zeroize::ZeroizeOnDrop) {}
        wipes_on_drop(&snapshot.0);
        clear();
        clear();
        assert!(WRAP_KEY.lock().unwrap().is_none());
        assert!(keys().lock().unwrap().is_empty());
        assert_eq!(*snapshot.0, [0x5a; 16]);
    }

    fn elf32_fixture() -> Vec<u8> {
        let mut elf = vec![0u8; 0x180];
        elf[..6].copy_from_slice(b"\x7fELF\x01\x01");
        elf[32..36].copy_from_slice(&0x80u32.to_le_bytes());
        elf[46..48].copy_from_slice(&40u16.to_le_bytes());
        elf[48..50].copy_from_slice(&3u16.to_le_bytes());
        elf[50..52].copy_from_slice(&1u16.to_le_bytes());
        let shstr = 0x80 + 40;
        elf[shstr + 16..shstr + 20].copy_from_slice(&0x110u32.to_le_bytes());
        elf[shstr + 20..shstr + 24].copy_from_slice(&7u32.to_le_bytes());
        elf[0x110..0x117].copy_from_slice(b"\0.text\0");
        let text = 0x80 + 80;
        elf[text..text + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[text + 16..text + 20].copy_from_slice(&0x140u32.to_le_bytes());
        elf[text + 20..text + 24].copy_from_slice(&16u32.to_le_bytes());
        for (index, byte) in elf[0x140..0x150].iter_mut().enumerate() {
            *byte = index as u8;
        }
        elf
    }

    #[test]
    fn rc4_elf_text_is_reversible_and_leaves_other_bytes() {
        let original = elf32_fixture();
        let encrypted = decrypt_elf_text(&original, &[7u8; 16]).unwrap();
        assert_ne!(&encrypted[0x140..0x150], &original[0x140..0x150]);
        assert_eq!(&encrypted[..0x140], &original[..0x140]);
        assert_eq!(decrypt_elf_text(&encrypted, &[7u8; 16]).unwrap(), original);
    }

    #[test]
    fn 认证表的完整密文摘要拒绝头部和代码篡改() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let original = elf32_fixture();
        let encrypted = decrypt_elf_text(&original, &[7; 16]).unwrap();
        keys().lock().unwrap().insert(
            "libtest.so".into(),
            (
                Zeroizing::new([7; 16]),
                vec![Sha256::digest(&encrypted).into()],
            ),
        );
        *FUNCTION_GRANULAR.lock().unwrap() = false;
        *CIPHER_MODE.lock().unwrap() = CipherMode::Rc4;
        assert_eq!(decrypt_so("libtest.so", &encrypted).unwrap(), original);
        for offset in [9, 0x140, encrypted.len() - 1] {
            let mut changed = encrypted.clone();
            changed[offset] ^= 1;
            assert_eq!(decrypt_so("libtest.so", &changed).unwrap_err(), "N84");
        }
        assert_eq!(
            decrypt_so("libtest.so", &encrypted[..64]).unwrap_err(),
            "N84"
        );
        clear();
    }

    #[test]
    fn 新表拒绝缺失截断摘要和格式降级并保留旧表读取() {
        let mut legacy = 1u32.to_le_bytes().to_vec();
        legacy.extend_from_slice(&10u16.to_le_bytes());
        legacy.extend_from_slice(b"libtest.so");
        legacy.extend_from_slice(&[7; 16]);
        assert!(parse_key_table(&legacy, false).unwrap()["libtest.so"]
            .1
            .is_empty());
        assert!(parse_key_table(&legacy, true).is_err());
        let mut records = legacy.clone();
        records.extend_from_slice(&2u16.to_le_bytes());
        records.extend_from_slice(&[0xa5; 32]);
        records.extend_from_slice(&[0x5a; 32]);
        assert_eq!(
            parse_key_table(&records, true).unwrap()["libtest.so"]
                .1
                .len(),
            2
        );
        for length in legacy.len()..records.len() {
            assert!(parse_key_table(&records[..length], true).is_err());
        }
        for count in [0u16, 65] {
            let mut changed = legacy.clone();
            changed.extend_from_slice(&count.to_le_bytes());
            changed.extend_from_slice(&[0; 64]);
            assert!(parse_key_table(&changed, true).is_err());
        }
        let mut authenticated = b"PSO3".to_vec();
        authenticated.extend_from_slice(&records);
        assert!(parse_key_table(&authenticated, false).is_err());
        assert!(parse_key_table(&records, false).is_err());
    }

    #[test]
    fn malformed_elf_is_rejected() {
        assert!(decrypt_elf_text(b"not an elf", &[0u8; 16]).is_err());
    }

    #[test]
    fn function_granular_mode_requires_symbol_ranges() {
        assert!(
            decrypt_elf_functions_chacha20("libtest.so", &elf32_fixture(), &[7u8; 16]).is_err()
        );
        assert!(decrypt_elf_functions_rc4(&elf32_fixture(), &[7u8; 16]).is_err());
    }

    fn hex(data: &[u8]) -> String {
        let mut text = String::with_capacity(data.len() * 2);
        for byte in data {
            text.push_str(&format!("{byte:02x}"));
        }
        text
    }

    #[test]
    fn pso4_region_key_and_chacha20_match_packer_kat() {
        // 与 tests/java/.../NativeSoCipherCheck.java 共用同一组 KAT；
        // 任一端的派生编码或计数器语义变化都会在这里失败。
        let key = derive_region_key(
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            "libreview.so",
            2,
            183,
            0x140,
            260,
        )
        .unwrap();
        assert_eq!(
            hex(&*key),
            "08cbd0e9294969318dbf13a3937b23991af67f44f54640e3eaaa0c9af35e2d5d"
        );
        let arm = derive_region_key(&[0; 16], "libreview.so", 1, 40, 0x140, 260).unwrap();
        assert_ne!(*key, *arm, "不同 ABI 必须派生不同区域密钥");

        let mut data: Vec<u8> = (0u8..64).collect();
        let mut cipher = ChaCha20::new((&*key).into(), (&[0u8; 12]).into());
        cipher.apply_keystream(&mut data);
        assert_eq!(
            hex(&data),
            "eafd25707496960bc985b04875ca1b0cbf8109a9ebc41bef1a16529cf050420\
             337108c6338a6bfd4f139f3a0c6ff9fa2f74e59be6a909c75a751870b82e47d31"
                .replace(char::is_whitespace, "")
        );

        // RFC 8439 §2.4.2：计数器 1 的块偏移必须与 Java ChaCha20ParameterSpec 一致。
        use chacha20::cipher::StreamCipherSeek;
        let mut rfc_key = [0u8; 32];
        for (index, byte) in rfc_key.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let rfc_nonce = [0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let mut rfc_plain = b"Ladies and Gentlemen of the class of '99: If I could offer you \
            only one tip for the future, sunscreen would be it."
            .to_vec();
        let mut rfc_cipher = ChaCha20::new((&rfc_key).into(), (&rfc_nonce).into());
        rfc_cipher.seek(64u64);
        rfc_cipher.apply_keystream(&mut rfc_plain);
        assert_eq!(
            hex(&rfc_plain[..32]),
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
        );
    }

    #[test]
    fn pso4_每个区域使用不同密钥流且可完整还原() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let original = elf64_function_fixture();
        let master = [0x11u8; 16];
        let name = "libfixture.so";
        let ranges = elf_function_ranges(&original).unwrap();
        assert_eq!(ranges.len(), 2);
        let mut encrypted = original.clone();
        for (offset, size) in &ranges {
            let key = derive_region_key(&master, name, 2, 183, *offset, *size).unwrap();
            let mut cipher = ChaCha20::new((&*key).into(), (&[0u8; 12]).into());
            cipher.apply_keystream(&mut encrypted[*offset..*offset + *size]);
        }
        // 两段明文相同；若复用密钥流，密文也会相同。这正是审查中可恢复另一区域的成因。
        assert_ne!(
            &encrypted[ranges[0].0..ranges[0].0 + ranges[0].1],
            &encrypted[ranges[1].0..ranges[1].0 + ranges[1].1]
        );
        assert_eq!(
            decrypt_elf_functions_chacha20(name, &encrypted, &master).unwrap(),
            original
        );
    }

    /// 64 位 ELF：.text 内两段等长、不相邻的函数，用于验证区域密钥隔离。
    fn elf64_function_fixture() -> Vec<u8> {
        let mut elf = vec![0u8; 0x900];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[40..48].copy_from_slice(&0x200u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&5u16.to_le_bytes());
        elf[62..64].copy_from_slice(&1u16.to_le_bytes());

        let shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
        elf[0x880..0x880 + shstr.len()].copy_from_slice(shstr);
        let strtab = b"\0known\0business\0";
        elf[0x850..0x850 + strtab.len()].copy_from_slice(strtab);

        for index in 0..3u8 {
            let entry = 0x800 + usize::from(index) * 24;
            let (name_offset, value, size) = match index {
                0 => (0u32, 0u64, 0u64),
                1 => (1, 0x1000, 260),
                _ => (7, 0x1200, 260),
            };
            elf[entry..entry + 4].copy_from_slice(&name_offset.to_le_bytes());
            elf[entry + 4] = if index == 0 { 0 } else { 0x12 };
            elf[entry + 6..entry + 8].copy_from_slice(&2u16.to_le_bytes());
            elf[entry + 8..entry + 16].copy_from_slice(&value.to_le_bytes());
            elf[entry + 16..entry + 24].copy_from_slice(&size.to_le_bytes());
        }

        let mut section = |index: usize,
                           name: u32,
                           kind: u32,
                           address: u64,
                           offset: u64,
                           size: u64,
                           link: u32,
                           entry_size: u64| {
            let start = 0x200 + index * 64;
            elf[start..start + 4].copy_from_slice(&name.to_le_bytes());
            elf[start + 4..start + 8].copy_from_slice(&kind.to_le_bytes());
            elf[start + 16..start + 24].copy_from_slice(&address.to_le_bytes());
            elf[start + 24..start + 32].copy_from_slice(&offset.to_le_bytes());
            elf[start + 32..start + 40].copy_from_slice(&size.to_le_bytes());
            elf[start + 40..start + 44].copy_from_slice(&link.to_le_bytes());
            elf[start + 56..start + 64].copy_from_slice(&entry_size.to_le_bytes());
        };
        section(1, 23, 3, 0, 0x880, shstr.len() as u64, 0, 0);
        section(2, 1, 1, 0x1000, 0x400, 0x400, 0, 0);
        section(3, 7, 2, 0, 0x800, 72, 4, 24);
        section(4, 15, 3, 0, 0x850, strtab.len() as u64, 0, 0);

        // 两个函数体填相同明文，方便直接观察密钥流是否复用。
        for index in 0..260 {
            let value = (index % 251) as u8;
            elf[0x400 + index] = value;
            elf[0x600 + index] = value;
        }
        elf
    }
}
