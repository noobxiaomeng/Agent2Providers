//! 旧平铺/CPA {auth,account} 字段归一；读取与续期不能丢失原设备密钥。
//! variant 决定 OAuth 归属候选，不决定聊天 function；Intl 一律在入口拒绝。

use super::{device, util};
use agent2api_wasm_sdk::{json, Error, Result, Value};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

pub const LEAD_MS: i64 = 24 * 3600 * 1000;
pub const MAX_AGE_MS: i64 = 15 * 24 * 3600 * 1000;

pub fn variant(secret: &Value) -> &str {
    if secret["variant"] == "cn" {
        "cn"
    } else {
        "solo"
    }
}

pub fn check_variant(value: &str) -> Result<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "intl" | "solo-intl" => Err(Error::http(
            400,
            "Trae 国际版需要独立身份与目录，不能使用国内提供商",
        )),
        "cn" => Ok("cn"),
        _ => Ok("solo"),
    }
}

pub fn parse(payload: &Value) -> Result<Value> {
    let mut payload = payload;
    for key in ["pluginSecret", "secret"] {
        if payload[key].is_object() {
            payload = &payload[key];
        }
    }
    let auth = payload
        .get("auth")
        .filter(|v| v.is_object())
        .unwrap_or(payload);
    // 旧导入可能把资料或设备字段留在顶层；嵌套已给实值时始终优先，
    // 缺失才取同名顶层值，不能把旧顶层令牌覆盖新auth令牌。
    let pick = |keys: &[&str]| {
        let value = util::text(auth, keys);
        if value.is_empty() {
            util::text(payload, keys)
        } else {
            value
        }
    };
    let empty = Value::Null;
    let profile = payload
        .get("account")
        .filter(|v| v.is_object())
        .unwrap_or(&empty);
    if !auth.is_object() {
        return Err(Error::http(400, "Trae 凭据必须是 JSON 对象"));
    }
    let mut out = json!({ "variant": check_variant(&pick(&["variant"]))? });
    for field in [
        "accessToken",
        "refreshToken",
        "machineId",
        "deviceId",
        "authClientId",
    ] {
        let text = if field == "authClientId" {
            pick(&["authClientId", "ClientID", "clientId"])
        } else {
            pick(&[field])
        };
        if !text.is_empty() {
            out[field] = json!(util::header(
                &text,
                if field.ends_with("Token") { 16384 } else { 256 }
            )?);
        }
    }
    // 客户端版本指纹（版本号 / 版本码）：凭据里显式给了才带上，聊天与目录请求按它发；不给就用插件默认。
    let client_version = pick(&["clientVersion"]);
    if !client_version.is_empty() {
        if client_version.len() > 32
            || !client_version
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        {
            return Err(Error::http(400, "Trae 客户端版本号只能是数字、字母、点和短横线"));
        }
        out["clientVersion"] = json!(client_version);
    }
    let client_version_code = pick(&["clientVersionCode"]);
    if !client_version_code.is_empty() {
        if !(6..=12).contains(&client_version_code.len())
            || !client_version_code.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Error::http(400, "Trae 客户端版本码只能是 6 到 12 位数字"));
        }
        out["clientVersionCode"] = json!(client_version_code);
    }
    for field in [
        "accessToken",
        "refreshToken",
        "machineId",
        "deviceId",
        "authClientId",
        "devicePublicKey",
        "devicePrivateKey",
    ] {
        if [auth.get(field), payload.get(field)]
            .into_iter()
            .flatten()
            .any(|v| !v.is_null() && !v.is_string())
        {
            return Err(Error::http(400, "Trae 凭据、设备标识和密钥必须是文本"));
        }
    }
    if util::text(&out, &["accessToken", "refreshToken"]).is_empty() {
        return Err(Error::http(
            400,
            "Trae 凭据缺少 accessToken 或 refreshToken",
        ));
    }
    let host = pick(&["apiHost"]);
    if !host.is_empty() {
        out["apiHost"] = json!(util::account_origin(&host)?);
    }
    let domain = pick(&["domain"]);
    if !domain.is_empty() {
        let domain = domain.trim_start_matches("https://").trim_end_matches('/');
        if !matches!(domain, "trae.cn" | "trae.com.cn") {
            return Err(Error::http(400, "Trae 凭据不属于已接入的国内服务"));
        }
        out["domain"] = json!(domain);
    }
    for field in ["uid", "enterpriseId", "nickname"] {
        let value = [profile.get(field), auth.get(field), payload.get(field)]
            .into_iter()
            .flatten()
            .map(util::scalar)
            .find(|v| !v.is_empty())
            .unwrap_or_default();
        if value.len() > 480 || value.chars().any(char::is_control) {
            return Err(Error::http(400, "Trae 账号资料格式无效"));
        }
        if !value.is_empty() {
            out[field] = json!(value);
        }
    }
    let public = pick(&["devicePublicKey"]);
    let private = pick(&["devicePrivateKey"]);
    device::validate(&public, &private)?;
    if !public.is_empty() {
        out["devicePublicKey"] = json!(public);
        out["devicePrivateKey"] = json!(private);
    }
    if let Some(at) = ["expiresAt", "expiresAtMs", "TokenExpireAt", "tokenExpireAt"]
        .iter()
        .find_map(|key| util::millis(&auth[*key]))
        .or_else(|| {
            ["expiresAt", "expiresAtMs", "TokenExpireAt", "tokenExpireAt"]
                .iter()
                .find_map(|key| util::millis(&payload[*key]))
        })
    {
        out["expiresAt"] = json!(at);
    }
    for field in ["name", "source"] {
        let value = util::text(payload, &[field]);
        if !value.is_empty() {
            out[field] = json!(util::safe_text(&value, 100));
        }
    }
    Ok(out)
}

fn jwt(secret: &Value) -> Option<Value> {
    let token = secret["accessToken"].as_str()?;
    let payload = token.split('.').nth(1)?.trim_end_matches('=');
    if payload.len() > 24 * 1024 {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn expiry(secret: &Value) -> Option<i64> {
    let claims = jwt(secret).unwrap_or(Value::Null);
    ["exp", "TokenExpireAt", "tokenExpireAt"]
        .iter()
        .find_map(|field| util::millis(&claims[*field]))
        .or_else(|| util::millis(&secret["expiresAt"]))
}

pub fn needs_refresh_within(secret: &Value, now: i64, min_lead_ms: i64) -> bool {
    if util::text(secret, &["accessToken"]).is_empty() {
        return true;
    }
    let lead = LEAD_MS.max(min_lead_ms.max(0));
    expiry(secret).is_some_and(|at| at.saturating_sub(now) <= lead)
        || jwt(secret)
            .and_then(|claims| util::integer(&claims["iat"]))
            .filter(|at| *at > 0)
            .is_some_and(|at| now.saturating_sub(at.saturating_mul(1000)) >= MAX_AGE_MS)
}

pub fn needs_refresh(secret: &Value, now: i64) -> bool {
    needs_refresh_within(secret, now, 0)
}

pub fn token(secret: &Value) -> Result<String> {
    check_variant(&util::text(secret, &["variant"]))?;
    let token = util::header(&util::text(secret, &["accessToken"]), 16384)?;
    if token.is_empty() {
        return Err(super::errors::expired());
    }
    if let Some(at) = expiry(secret) {
        if at <= util::now()? {
            return Err(super::errors::expired());
        }
    }
    Ok(token)
}

pub fn binding(secret: &Value) -> String {
    // 换凭据后的旧目录不能授权新token；正常续期后下一轮按当前账号重取。
    util::digest(
        json!([
            variant(secret),
            secret["uid"],
            secret["deviceId"],
            secret["machineId"],
            util::text(secret, &["accessToken"])
        ])
        .to_string()
        .as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_extra(extra: Value) -> Result<Value> {
        let mut payload = json!({ "accessToken": "a.b.c", "refreshToken": "r", "uid": "u" });
        for (key, value) in extra.as_object().into_iter().flatten() {
            payload[key] = value.clone();
        }
        parse(&payload)
    }

    #[test]
    fn client_version_fingerprint_is_absent_unless_given() {
        let out = parse_extra(json!({})).unwrap();
        assert!(out.get("clientVersion").is_none());
        assert!(out.get("clientVersionCode").is_none());
    }

    #[test]
    fn well_formed_client_version_fingerprint_passes_through() {
        let out = parse_extra(json!({ "clientVersion": "3.4.30", "clientVersionCode": "20000106" })).unwrap();
        assert_eq!(out["clientVersion"], "3.4.30");
        assert_eq!(out["clientVersionCode"], "20000106");
    }

    #[test]
    fn malformed_client_version_fingerprint_is_rejected() {
        assert!(parse_extra(json!({ "clientVersion": "3.4;30" })).is_err());
        assert!(parse_extra(json!({ "clientVersion": "Trae/3.4.30" })).is_err());
        assert!(parse_extra(json!({ "clientVersionCode": "2000010a" })).is_err());
        assert!(parse_extra(json!({ "clientVersionCode": "1234" })).is_err());
        // 非文本的值与其它文本字段同口径：当作没给，不报错也不带上
        let ignored = parse_extra(json!({ "clientVersionCode": 20000106 })).unwrap();
        assert!(ignored.get("clientVersionCode").is_none());
    }
}
