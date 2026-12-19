//! 原生 trae/device.rs 的 P-256 SPKI 公钥与 PKCS#8 私钥格式。
//! 仅 SDK 提供随机标量；不启用 p256/std、getrandom、WASI，也不生成伪造设备密钥。

use super::util;
use agent2api_wasm_sdk::{json, Error, Result, Value};
use base64::{engine::general_purpose::STANDARD, Engine};
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey},
};

fn pem(label: &str, bytes: &[u8]) -> String {
    let encoded = STANDARD.encode(bytes);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in encoded.as_bytes().chunks(64) {
        out.extend(line.iter().map(|byte| char::from(*byte)));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn der(label: &str, value: &str) -> Result<Vec<u8>> {
    let invalid = || Error::http(400, "Trae 设备密钥不是有效 PEM");
    if value.len() > 8192 {
        return Err(invalid());
    }
    let value = value
        .trim()
        .strip_prefix(&format!("-----BEGIN {label}-----"))
        .ok_or_else(invalid)?;
    let value = value
        .strip_suffix(&format!("-----END {label}-----"))
        .ok_or_else(invalid)?;
    let encoded: String = value.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    STANDARD.decode(encoded).map_err(|_| invalid())
}

pub fn generate() -> Result<Value> {
    for _ in 0..16 {
        let mut bytes = util::random(32)?;
        let signing = SigningKey::from_slice(&bytes);
        bytes.fill(0);
        let Ok(key) = signing else {
            continue;
        };
        let public = key
            .verifying_key()
            .to_public_key_der()
            .map_err(|_| Error::http(503, "Trae 设备公钥编码失败"))?;
        let private = key
            .to_pkcs8_der()
            .map_err(|_| Error::http(503, "Trae 设备私钥编码失败"))?;
        return Ok(
            json!({ "devicePublicKey": pem("PUBLIC KEY", public.as_bytes()),
            "devicePrivateKey": pem("PRIVATE KEY", private.as_bytes()) }),
        );
    }
    Err(Error::http(503, "Trae 设备密钥生成失败，请重新登录"))
}

pub fn proof(path: &str, client: &str, refresh: &str, private: &str) -> Result<Value> {
    let mut bytes = der("PRIVATE KEY", private)?;
    let key = SigningKey::from_pkcs8_der(&bytes);
    bytes.fill(0);
    let key = key.map_err(|_| Error::http(400, "Trae 设备私钥不是有效 P-256 PKCS#8"))?;
    let timestamp = util::now()? / 1000;
    let nonce = util::random_hex(16)?;
    let mut text = format!("POST\n{path}\n{client}\n{refresh}\n{timestamp}\n{nonce}").into_bytes();
    let signed: Signature = key.sign(&text);
    text.fill(0);
    Ok(
        json!({ "Signature": STANDARD.encode(signed.to_der().as_bytes()),
        "Timestamp": timestamp, "Nonce": nonce }),
    )
}

pub fn validate(public: &str, private: &str) -> Result<()> {
    if public.is_empty() && private.is_empty() {
        return Ok(());
    }
    if public.is_empty() || private.is_empty() {
        return Err(Error::http(
            400,
            "Trae 设备公钥与私钥必须成对提供；不能补一把新密钥冒充旧绑定",
        ));
    }
    let mut private = der("PRIVATE KEY", private)?;
    let key = SigningKey::from_pkcs8_der(&private);
    private.fill(0);
    let key = key.map_err(|_| Error::http(400, "Trae 设备私钥不是有效 P-256 PKCS#8"))?;
    let actual = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|_| Error::http(400, "Trae 设备公钥无法校验"))?;
    if actual.as_bytes() != der("PUBLIC KEY", public)? {
        return Err(Error::http(
            400,
            "Trae 设备公私钥不匹配，请导入原始成对密钥",
        ));
    }
    Ok(())
}

pub fn is_15_digits(value: &str) -> bool {
    value.len() == 15
        && value.bytes().all(|b| b.is_ascii_digit())
        && !value.starts_with('0')
}

pub fn is_64_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 没有设备标识的凭据（批量导入的账号常这样）与旧形态同样处理：
/// 它们发出的请求不带 x-device-id / x-machine-id，同样会被上游按 4011 限流。
pub fn is_old_shape(secret: &Value) -> bool {
    let device_id = util::text(secret, &["deviceId"]);
    let machine_id = util::text(secret, &["machineId"]);
    (device_id.is_empty() && machine_id.is_empty())
        || (!device_id.is_empty() && !is_15_digits(&device_id)
            || (!machine_id.is_empty() && !is_64_hex(&machine_id)))
}

/// 由账号原设备标识确定性派生 15 位数字 deviceId（首位非 0），与 Trae CN 官方客户端形态一致。
pub fn ug_device_id(secret: &Value) -> String {
    let id = util::text(secret, &["deviceId"]);
    if is_15_digits(&id) {
        return id;
    }
    let uid = util::text(secret, &["uid"]);
    if id.is_empty() && uid.is_empty() {
        return id;
    }
    let hash = util::digest(format!("trae-cn-device\0{id}\0{uid}").as_bytes());
    let mut rem: u128 = 0;
    for byte in hash.as_bytes().iter().take(30) {
        let nibble = match *byte {
            b'0'..=b'9' => (*byte - b'0') as u128,
            b'a'..=b'f' => (*byte - b'a' + 10) as u128,
            b'A'..=b'F' => (*byte - b'A' + 10) as u128,
            _ => 0,
        };
        rem = (rem * 16 + nibble) % 900_000_000_000_000;
    }
    (100_000_000_000_000u128 + rem).to_string()
}

/// 由账号原设备标识确定性派生聊天用 15 位 deviceId + 64 位十六进制 machineId。
/// 不修改持久化凭据（刷新令牌仍绑定原设备），仅用于旧形态账号触发 4011 时的聊天请求头。
pub fn chat_device_secret(secret: &Value) -> Option<Value> {
    let current_device = util::text(secret, &["deviceId"]);
    let current_machine = util::text(secret, &["machineId"]);
    let uid = util::text(secret, &["uid"]);
    let next_device = ug_device_id(secret);
    if !is_15_digits(&next_device) {
        return None;
    }
    let next_machine = if is_64_hex(&current_machine) {
        current_machine.clone()
    } else {
        util::digest(format!("trae-cn-machine\0{current_machine}\0{uid}").as_bytes())
    };
    if next_device == current_device && next_machine == current_machine {
        return None;
    }
    let mut derived = secret.clone();
    derived["deviceId"] = json!(next_device);
    derived["machineId"] = json!(next_machine);
    Some(derived)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_device_counts_as_old_shape() {
        assert!(is_old_shape(&json!({ "uid": "u-1", "variant": "solo" })));
        assert!(is_old_shape(&json!({ "deviceId": "00000000-0000-4000-8000-000000000001" })));
        assert!(!is_old_shape(&json!({
            "deviceId": "123456789012345",
            "machineId": "0".repeat(64)
        })));
    }

    #[test]
    fn derived_device_for_missing_device_is_stable_and_well_shaped() {
        let secret = json!({ "uid": "u-1", "variant": "solo" });
        let first = chat_device_secret(&secret).expect("derived device");
        let second = chat_device_secret(&secret).expect("derived device");
        assert_eq!(first, second);
        assert!(is_15_digits(first["deviceId"].as_str().unwrap_or_default()));
        assert!(is_64_hex(first["machineId"].as_str().unwrap_or_default()));
    }
}
