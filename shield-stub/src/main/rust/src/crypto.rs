use chacha20poly1305::{
    aead::{Aead, AeadInPlace, KeyInit},
    ChaCha20Poly1305, Nonce, Tag,
};
use hkdf::Hkdf;
use sha2::Sha256;

pub fn derive_key(ikm: &[u8], nonce: &[u8; 12], cert_fingerprint: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(nonce), ikm);
    let mut okm = [0u8; 32];
    hk.expand(cert_fingerprint, &mut okm)
        .expect("HKDF expand 长度固定为 32，不会失败");
    okm
}

pub fn derive_envelope_key(cert_fingerprint: &[u8], build_id: &[u8; 16]) -> [u8; 32] {
    // cert_fingerprint 与 build_id 均随包公开；该层只提高静态扫描成本，
    // 不提供客户端秘密存储能力。
    let hk = Hkdf::<Sha256>::new(Some(build_id), cert_fingerprint);
    let mut okm = [0u8; 32];
    hk.expand(b"mocika-shield/dexb/v6/envelope", &mut okm)
        .expect("HKDF expand 长度固定为 32，不会失败");
    okm
}

pub fn derive_xop_pvm2_key(ikm: &[u8], cert_fingerprint: &[u8]) -> [u8; 16] {
    let hk = Hkdf::<Sha256>::new(Some(cert_fingerprint), ikm);
    let mut okm = [0u8; 16];
    hk.expand(b"mocika-shield/xop-pvm2/v1", &mut okm)
        .expect("HKDF expand length is fixed at 16");
    okm
}

pub fn derive_assets_pas2_key(ikm: &[u8], cert_fingerprint: &[u8]) -> [u8; 16] {
    let hk = Hkdf::<Sha256>::new(Some(cert_fingerprint), ikm);
    let mut okm = [0u8; 16];
    hk.expand(b"mocika-shield/assets-pas2/v1", &mut okm)
        .expect("HKDF expand length is fixed at 16");
    okm
}

pub fn derive_native_so_key(ikm: &[u8], cert_fingerprint: &[u8]) -> [u8; 16] {
    let hk = Hkdf::<Sha256>::new(Some(cert_fingerprint), ikm);
    let mut okm = [0u8; 16];
    hk.expand(b"mocika-shield/native-so/v1", &mut okm)
        .expect("HKDF expand length is fixed at 16");
    okm
}

pub fn derive_route_assets_key(ikm: &[u8], cert_fingerprint: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(cert_fingerprint), ikm);
    let mut okm = [0u8; 32];
    hk.expand(b"mocika-shield/route-assets/v1", &mut okm)
        .expect("HKDF expand length is fixed at 32");
    okm
}

pub fn decrypt(ciphertext: &[u8], key: &[u8; 32], nonce: &[u8; 12]) -> Result<Vec<u8>, String> {
    decrypt_with_aad(ciphertext, key, nonce, &[])
}

pub fn decrypt_with_aad(
    ciphertext: &[u8],
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(nonce);
    cipher
        .decrypt(
            nonce,
            chacha20poly1305::aead::Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "ChaCha20-Poly1305 解密失败：数据已损坏或密钥不匹配".to_string())
}

/// 调用方拥有并负责清理缓冲；认证通过前不得使用其中数据。
pub fn decrypt_in_place<'a>(
    ciphertext: &'a mut [u8],
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
) -> Result<&'a [u8], String> {
    let length = ciphertext.len().checked_sub(16).ok_or("密文缺少认证标签")?;
    let (message, tag) = ciphertext.split_at_mut(length);
    ChaCha20Poly1305::new(key.into())
        .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, message, Tag::from_slice(tag))
        .map_err(|_| "ChaCha20-Poly1305 认证失败".to_string())?;
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 通用与_neon_构建均符合_rfc8439_认证向量() {
        // RFC 8439 §2.8.2 的独立期望值；避免仅验证同一后端自加密后自解密。
        let key = std::array::from_fn(|i| 0x80 + i as u8);
        let nonce = [7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let expected = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let hex = concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692",
            "ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4",
            "def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
        );
        let mut ciphertext: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(
            decrypt_with_aad(&ciphertext, &key, &nonce, &aad).unwrap(),
            expected
        );
        assert_eq!(
            decrypt_in_place(&mut ciphertext, &key, &nonce, &aad).unwrap(),
            expected
        );
    }

    #[test]
    fn different_nonces_produce_different_keys() {
        let ikm = b"same-ikm";
        let fp = b"AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        let n1 = [0u8; 12];
        let n2 = [1u8; 12];
        assert_ne!(derive_key(ikm, &n1, fp), derive_key(ikm, &n2, fp));
    }

    #[test]
    fn different_fingerprints_produce_different_keys() {
        let ikm = b"same-ikm";
        let nonce = [0u8; 12];
        let fp1 = b"AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        let fp2 = b"0011223344556677889900AABBCCDDEEFF00112233445566778899AABBCCDDEE";
        assert_ne!(derive_key(ikm, &nonce, fp1), derive_key(ikm, &nonce, fp2));
    }

    #[test]
    fn decrypt_is_symmetric_with_encrypt() {
        use chacha20poly1305::aead::Aead as _;
        let ikm = b"test-key";
        let nonce = [42u8; 12];
        let fp = b"AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        let key = derive_key(ikm, &nonce, fp);

        let plaintext = b"dex payload data";
        let cipher = ChaCha20Poly1305::new((&key).into());
        let n = Nonce::from_slice(&nonce);
        let ciphertext = cipher.encrypt(n, plaintext.as_ref()).unwrap();

        let decrypted = decrypt(&ciphertext, &key, &nonce).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn tampered_ciphertext_returns_error() {
        use chacha20poly1305::aead::Aead as _;
        let ikm = b"key";
        let nonce = [7u8; 12];
        let fp = b"fingerprint";
        let key = derive_key(ikm, &nonce, fp);

        let plaintext = b"data";
        let cipher = ChaCha20Poly1305::new((&key).into());
        let n = Nonce::from_slice(&nonce);
        let mut ciphertext = cipher.encrypt(n, plaintext.as_ref()).unwrap();
        ciphertext[0] ^= 0xFF;

        assert!(decrypt(&ciphertext, &key, &nonce).is_err());
    }

    #[test]
    fn 原地认证复用缓冲且拒绝错误头和截断() {
        let key = [7; 32];
        let nonce = [9; 12];
        let aad = b"header";
        for size in [0, 1, 63, 64, 65, 65537] {
            let expected = vec![5; size];
            let ciphertext = ChaCha20Poly1305::new((&key).into())
                .encrypt(
                    Nonce::from_slice(&nonce),
                    chacha20poly1305::aead::Payload {
                        msg: &expected,
                        aad,
                    },
                )
                .unwrap();
            let mut owned = ciphertext.clone();
            let pointer = owned.as_ptr();
            let plain = decrypt_in_place(&mut owned, &key, &nonce, aad).unwrap();
            assert_eq!(plain, expected);
            assert_eq!(plain.as_ptr(), pointer);
            assert!(decrypt_in_place(&mut ciphertext.clone(), &key, &nonce, b"wrong").is_err());
            for end in [0, 15, ciphertext.len() - 1] {
                assert!(
                    decrypt_in_place(&mut ciphertext[..end].to_vec(), &key, &nonce, aad).is_err()
                );
            }
        }
    }

    #[test]
    fn xop_key_is_certificate_bound() {
        assert_ne!(
            derive_xop_pvm2_key(b"ikm", b"cert-a"),
            derive_xop_pvm2_key(b"ikm", b"cert-b")
        );
    }

    #[test]
    fn assets_key_is_domain_separated_from_pvm2() {
        assert_ne!(
            derive_assets_pas2_key(b"ikm", b"cert"),
            derive_xop_pvm2_key(b"ikm", b"cert")
        );
    }

    #[test]
    fn native_so_key_is_domain_separated() {
        assert_ne!(
            derive_native_so_key(b"ikm", b"cert"),
            derive_assets_pas2_key(b"ikm", b"cert")
        );
        assert_ne!(
            derive_native_so_key(b"ikm", b"cert"),
            derive_xop_pvm2_key(b"ikm", b"cert")
        );
    }
}
