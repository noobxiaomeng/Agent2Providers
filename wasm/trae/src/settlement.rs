//! Per-turn commercial usage recovery and fail-closed bill-to-SSE matching.

use super::{client, credentials, endpoints, headers, util};
use agent2api_wasm_sdk::{self as sdk, json, Value};

#[derive(Clone, Copy, Debug, PartialEq)]
struct Bill {
    prompt: i64,
    completion: i64,
    cache_read: i64,
    cache_write: i64,
    credits: Option<f64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Applied,
    Empty,
    Mismatch,
    HttpError,
    TransportError,
}

struct Diagnostic {
    attempts: u8,
    outcome: Outcome,
    status: Option<u16>,
}

fn diagnostic(usage: &Value, detail: &Diagnostic) -> Value {
    let mut enriched = usage.clone();
    enriched["magpie_settlement"] = json!({
        "outcome": match detail.outcome {
            Outcome::Applied => "applied",
            Outcome::Empty => "empty",
            Outcome::Mismatch => "mismatch",
            Outcome::HttpError => "http_error",
            Outcome::TransportError => "transport_error",
        },
        "attempts": detail.attempts,
        "http_status": detail.status,
    });
    enriched
}

/// The primary credit field may have reduced precision.
/// Treat the breakdown as optional.
/// Compare both fields when available.
const CREDIT_TOLERANCE: f64 = 0.011;

fn credits(bill: &Value) -> Option<f64> {
    let amount = |key: &str| {
        bill.get(key)
            .and_then(util::number)
            .filter(|value| *value >= 0.0)
    };
    let rounded = amount("credits_float").or_else(|| amount("creditsFloat"));
    let detailed = bill
        .get("credits_by_source")
        .or_else(|| bill.get("creditsBySource"))
        .and_then(Value::as_object)
        .and_then(|sources| {
            sources
                .values()
                .map(|value| util::number(value).filter(|value| *value >= 0.0))
                .collect::<Option<Vec<f64>>>()
        })
        .filter(|parts| !parts.is_empty())
        .map(|parts| parts.iter().sum::<f64>())
        .filter(|sum| sum.is_finite())
        .map(|sum| (sum * 1e6).round() / 1e6);
    match (rounded, detailed) {
        (Some(rounded), Some(sum)) if (sum - rounded).abs() <= CREDIT_TOLERANCE => Some(sum),
        (Some(rounded), _) => Some(rounded),
        (None, sum) => sum,
    }
}

fn settled(payload: &Value) -> Option<Bill> {
    let data = payload
        .get("data")
        .filter(|value| value.is_object())
        .unwrap_or(payload);
    if data
        .get("code")
        .and_then(util::integer)
        .is_some_and(|code| code != 0)
    {
        return None;
    }
    let bill = data
        .get("user_usage_group_by_session")
        .or_else(|| data.get("userUsageGroupBySession"))
        .unwrap_or(data);
    let info = bill
        .get("extra_info")
        .or_else(|| bill.get("extraInfo"))?
        .as_object()?;
    let number = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| util::integer(&info[*key]))
            .filter(|number| *number >= 0)
    };
    let prompt = number(&["input_token", "inputToken"])?;
    let completion = number(&["output_token", "outputToken"])?;
    let cache_read = number(&["cache_read_token", "cacheReadToken"])?;
    let cache_write = number(&["cache_write_token", "cacheWriteToken"]).unwrap_or(0);
    (prompt > 0).then_some(Bill {
        prompt,
        completion,
        cache_read,
        cache_write,
        credits: credits(bill),
    })
}

fn apply(usage: &Value, bill: Bill) -> Option<Value> {
    let prompt = util::integer(&usage["prompt_tokens"]).filter(|number| *number > 0)?;
    let completion = util::integer(&usage["completion_tokens"])?;
    if bill.prompt != prompt
        || bill.completion != completion
        || bill.cache_read.saturating_add(bill.cache_write) > bill.prompt
    {
        return None;
    }
    let mut enriched = usage.clone();
    if bill.cache_read > 0 || bill.cache_write > 0 {
        if let Some(fields) = enriched.as_object_mut() {
            fields.remove("magpie_cache_unknown");
        }
    }
    if !enriched["prompt_tokens_details"].is_object() {
        enriched["prompt_tokens_details"] = json!({});
    }
    enriched["prompt_tokens_details"]["cached_tokens"] = json!(bill.cache_read);
    enriched["prompt_tokens_details"]["cache_write_tokens"] = json!(bill.cache_write);
    if let Some(credits) = bill.credits {
        enriched["credit"] = json!(credits);
    }
    if let Some(fields) = enriched.as_object_mut() {
        // Prefer the nested cached token count and remove stale zero aliases.
        for key in [
            "cache_read_input_tokens",
            "cache_creation_input_tokens",
            "cached_tokens",
            "prompt_cache_hit_tokens",
        ] {
            fields.remove(key);
        }
    }
    let explicit_zero = [
        "/prompt_tokens_details/cached_tokens",
        "/prompt_tokens_details/cache_write_tokens",
    ]
    .iter()
    .any(|path| usage.pointer(path).and_then(util::integer) == Some(0));
    if explicit_zero {
        if let Some(fields) = enriched.as_object_mut() {
            fields.insert("magpie_cache_unknown".into(), Value::Bool(true));
        }
    }
    let explicit_zero = [
        "/prompt_tokens_details/cached_tokens",
        "/prompt_tokens_details/cache_write_tokens",
    ]
    .iter()
    .any(|path| usage.pointer(path).and_then(util::integer) == Some(0));
    if explicit_zero {
        if let Some(fields) = enriched.as_object_mut() {
            fields.insert("magpie_cache_unknown".into(), Value::Bool(true));
        }
    }
    Some(enriched)
}

fn settle_with(
    turn_id: &str,
    mut lookup: impl FnMut(&str, u64) -> Result<(u16, Value), Outcome>,
) -> (Option<Bill>, Diagnostic) {
    let mut detail = Diagnostic {
        attempts: 0,
        outcome: Outcome::Empty,
        status: None,
    };
    for delay in [0, 250, 750, 1000] {
        if delay > 0 && sdk::sleep(delay).is_err() {
            detail.outcome = Outcome::TransportError;
            return (None, detail);
        }
        detail.attempts += 1;
        let payload = match lookup(turn_id, if delay >= 750 { 250 } else { 2_000 }) {
            Ok((status, payload)) => {
                detail.status = Some(status);
                payload
            }
            Err(outcome) => {
                detail.outcome = outcome;
                return (None, detail);
            }
        };
        let data = payload
            .get("data")
            .filter(|value| value.is_object())
            .unwrap_or(&payload);
        if data
            .get("code")
            .and_then(util::integer)
            .is_some_and(|code| code != 0)
        {
            detail.outcome = Outcome::HttpError;
            return (None, detail);
        }
        if let Some(bill) = settled(&payload) {
            detail.outcome = Outcome::Mismatch;
            return (Some(bill), detail);
        }
    }
    (None, detail)
}

pub fn recover(secret: &Value, turn_id: &str, original: &Value) -> Value {
    if turn_id.is_empty()
        || turn_id.len() > 128
        || !original.is_object()
        || (original
            .pointer("/prompt_tokens_details/cached_tokens")
            .and_then(util::integer)
            .unwrap_or(0)
            > 0
            && original
                .pointer("/prompt_tokens_details/cache_write_tokens")
                .and_then(util::integer)
                .unwrap_or(0)
                > 0)
    {
        return original.clone();
    }
    let token = credentials::token(secret);
    let Ok(token) = token else {
        return original.clone();
    };
    let (bill, mut detail) = settle_with(turn_id, |turn_id, timeout| {
        let reply = client::post_timeout(
            &format!("{}{}", endpoints::BILLING, endpoints::SESSION_USAGE),
            headers::settlement(&token),
            &json!({"session_id": turn_id}),
            timeout,
        )
        .map_err(|_| Outcome::TransportError)?;
        if !(200..300).contains(&reply.status) {
            return Err(Outcome::HttpError);
        }
        Ok((reply.status, reply.body))
    });
    bill.and_then(|bill| {
        let applied = apply(original, bill)?;
        detail.outcome = Outcome::Applied;
        Some(diagnostic(&applied, &detail))
    })
    .unwrap_or_else(|| diagnostic(original, &detail))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage() -> Value {
        json!({
            "prompt_tokens": 8192,
            "completion_tokens": 50,
            "total_tokens": 8242,
            "cache_read_input_tokens": 0,
            "cache_creation_input_tokens": 0,
            "magpie_cache_unknown": true
        })
    }

    fn bill(prompt: i64, completion: i64, cache_read: i64, cache_write: i64) -> Value {
        json!({"data": {"user_usage_group_by_session": {
            "extra_info": {"input_token": prompt, "output_token": completion,
                "cache_read_token": cache_read, "cache_write_token": cache_write},
            "credits_float": 0.02
        }}})
    }

    /// Synthetic fixture with credits and nested token detail.
    fn bill_with(fields: Value) -> Value {
        let mut payload = bill(8192, 50, 7680, 0);
        let record = payload["data"]["user_usage_group_by_session"]
            .as_object_mut()
            .expect("record");
        record.remove("credits_float");
        for (key, value) in fields.as_object().expect("fields") {
            record.insert(key.clone(), value.clone());
        }
        payload
    }

    fn credit_of(payload: &Value) -> Option<f64> {
        let bill = settled(payload).expect("settled fixture");
        apply(&usage(), bill).expect("matching turn").get("credit").and_then(Value::as_f64)
    }

    #[test]
    fn reports_empty_settlement_instead_of_silent_zero_cache() {
        let mut probes = 0;
        let bill = settle_with("turn-1", |_, _| {
            probes += 1;
            Ok((200, bill(0, 0, 0, 0)))
        });
        assert_eq!(bill.0, None);
        assert_eq!(probes, if cfg!(target_arch = "wasm32") { 4 } else { 1 });
        assert_eq!(
            diagnostic(&usage(), &Diagnostic {
                attempts: 4,
                outcome: Outcome::Empty,
                status: None,
            })["magpie_settlement"],
            json!({"outcome": "empty", "attempts": 4, "http_status": null})
        );
    }

    #[test]
    fn reports_output_mismatch_without_using_cache_from_another_turn() {
        let bill = settled(&bill(8192, 51, 7680, 0)).expect("settled fixture");
        assert_eq!(
            diagnostic(&usage(), &Diagnostic {
                attempts: 1,
                outcome: Outcome::Mismatch,
                status: Some(200),
            })["magpie_settlement"],
            json!({"outcome": "mismatch", "attempts": 1, "http_status": 200})
        );
        assert_eq!(apply(&usage(), bill), None);
    }

    #[test]
    fn rejects_conversation_totals_instead_of_double_billing() {
        let payload = bill(16384, 80, 7680, 0);
        let bill = settled(&payload).expect("settled fixture");
        assert_eq!(apply(&usage(), bill), None);
    }

    #[test]
    fn recovers_cache_and_removes_stale_zero_aliases() {
        let payload = bill(8192, 50, 7680, 0);
        let bill = settled(&payload).expect("settled fixture");
        let enriched = apply(&usage(), bill).expect("matching turn");
        assert_eq!(enriched["prompt_tokens"], 8192);
        assert_eq!(enriched["completion_tokens"], 50);
        assert_eq!(enriched["total_tokens"], 8242);
        assert_eq!(enriched["prompt_tokens_details"]["cached_tokens"], 7680);
        assert_eq!(enriched["prompt_tokens_details"]["cache_write_tokens"], 0);
        assert_eq!(enriched.get("cache_read_input_tokens"), None);
        assert_eq!(enriched.get("cache_creation_input_tokens"), None);
        assert_eq!(enriched.get("magpie_cache_unknown"), None);
    }

    #[test]
    fn does_not_accept_an_unsettled_zero_envelope() {
        assert_eq!(settled(&bill(0, 0, 0, 0)), None);
    }

    #[test]
    fn rejects_cache_that_exceeds_the_total_input() {
        let payload = bill(8192, 50, 8100, 100);
        let bill = settled(&payload).expect("settled fixture");
        assert_eq!(apply(&usage(), bill), None);
    }

    #[test]
    fn accepts_an_explicit_zero_cache_read_on_a_settled_turn() {
        let payload = bill(8192, 50, 0, 0);
        let bill = settled(&payload).expect("settled fixture");
        let enriched = apply(&usage(), bill).expect("matching turn");
        assert_eq!(enriched["prompt_tokens_details"]["cached_tokens"], 0);
        assert_eq!(enriched.get("cache_read_input_tokens"), None);
        assert_eq!(enriched.get("cache_creation_input_tokens"), None);
        assert_eq!(enriched["magpie_cache_unknown"], true);
    }

    #[test]
    fn reports_turn_credits_from_the_settled_bill() {
        assert_eq!(credit_of(&bill_with(json!({"credits_float": 0.4}))), Some(0.4));
    }

    #[test]
    fn prefers_credit_sources_that_agree_with_the_rounded_float() {
        let payload = bill_with(json!({"credits_float": 0, "credits_by_source": {"trae": "0.00500"}}));
        assert_eq!(credit_of(&payload), Some(0.005));
    }

    #[test]
    fn sums_every_credit_source() {
        let payload = bill_with(json!({"credits_by_source": {"a": "0.10", "b": 0.05}}));
        assert_eq!(credit_of(&payload), Some(0.15));
    }

    #[test]
    fn falls_back_to_the_rounded_float_when_sources_disagree() {
        let payload = bill_with(json!({"credits_float": 0.02, "credits_by_source": {"a": "1.5"}}));
        assert_eq!(credit_of(&payload), Some(0.02));
    }

    #[test]
    fn ignores_negative_or_unreadable_credits() {
        for fields in [
            json!({"credits_float": -1}),
            json!({"credits_float": "NaN"}),
            json!({"credits_by_source": {"a": "abc"}}),
            json!({"credits_by_source": {}}),
            json!({}),
        ] {
            assert_eq!(credit_of(&bill_with(fields.clone())), None, "{fields}");
        }
    }

    #[test]
    fn keeps_an_explicit_zero_credit() {
        assert_eq!(credit_of(&bill_with(json!({"credits_float": 0}))), Some(0.0));
    }
}
