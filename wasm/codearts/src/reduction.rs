use agent2api_wasm_sdk::{self as sdk, json, Value};

/// 老大指定 9.9 MiB 门槛；这里按 9,900,000 字节固定实现，避免浮点换算出现边界歧义。
pub const LIMIT: usize = 9_900_000;

pub struct Report {
    pub before: usize,
    pub after: usize,
    pub reasoning: usize,
}

/// 先清理历史思考，再按实际最终 JSON 字节判断；不能删用户消息或截断工具内容。
pub fn prepare(body: &mut Value) -> Result<Report, agent2api_wasm_sdk::Error> {
    let before = serde_json::to_vec(body)
        .map_err(|_| crate::errors::invalid("CodeArts 请求无法编码"))?
        .len();
    let reasoning = drop_historical_reasoning(body);
    let after = serde_json::to_vec(body)
        .map_err(|_| crate::errors::invalid("CodeArts 请求无法编码"))?
        .len();
    Ok(Report {
        before,
        after,
        reasoning,
    })
}

/// 清掉的部分占到原请求的一半以上，或者减完还贴着、超过上限（九成以上），才值得记一笔。
/// 绝大多数请求都会清掉一两成历史思考，逐条记只是刷屏（12-09 留存窗口里 2,447 条，
/// 清掉的部分多在 13%–30%，最大的一条减完才 2.85 MB，离 9.9 MB 的上限很远）。
pub fn notable(report: &Report) -> bool {
    let cleared = report.before.saturating_sub(report.after);
    report.before > 0 && cleared * 2 >= report.before || report.after * 10 >= LIMIT * 9
}

pub fn observe(report: &Report) {
    if !notable(report) {
        return;
    }
    // 仅固定类别与数值；不带正文、工具参数、账号或请求地址。级别用 debug：默认日志只留失败类。
    let _ = sdk::host(
        "log",
        json!({
            "level": "debug", "message": "CodeArts 请求减载诊断", "context": {
                "diagnostic":"codearts_request_reduction",
                "beforeBytes":report.before,
                "afterBytes":report.after,
                "reasoningBlocks":report.reasoning,
                "withinLimit":report.after <= LIMIT,
            }
        }),
    );
}

fn drop_historical_reasoning(body: &mut Value) -> usize {
    let mut dropped = 0;
    let Some(messages) = body["messages"].as_array_mut() else {
        return dropped;
    };
    for message in messages {
        if message["role"] != "assistant" {
            continue;
        }
        if let Some(row) = message.as_object_mut() {
            for key in ["reasoning_content", "reasoningContent", "reasoning"] {
                dropped += usize::from(row.remove(key).is_some());
            }
        }
        let Some(parts) = message["content"].as_array_mut() else {
            continue;
        };
        let before = parts.len();
        parts.retain(|part| {
            !matches!(
                part["type"].as_str(),
                Some("thinking" | "redacted_thinking")
            )
        });
        let removed = before - parts.len();
        dropped += removed;
        if removed > 0 && parts.is_empty() {
            message["content"] = Value::String(String::new());
        }
    }
    dropped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_thinking_blocks_are_removed_without_touching_task_or_tools() {
        let mut body = json!({"messages": [
            {"role":"user","content":[{"type":"text","text":"当前任务"}]},
            {"role":"assistant","content":[
                {"type":"thinking","thinking":"旧思考","signature":"旧签名"},
                {"type":"redacted_thinking","data":"旧密文"},
                {"type":"text","text":"保留正文"}
            ],"tool_calls":[{"id":"call-1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"a.rs\"}"}}]},
            {"role":"tool","tool_call_id":"call-1","content":"工具结果"}
        ]});
        let dropped = drop_historical_reasoning(&mut body);
        assert_eq!(2, dropped, "嵌套历史思考未清理");
        assert_eq!("当前任务", body["messages"][0]["content"][0]["text"]);
        assert_eq!("保留正文", body["messages"][1]["content"][0]["text"]);
        assert_eq!(
            "{\"path\":\"a.rs\"}",
            body["messages"][1]["tool_calls"][0]["function"]["arguments"]
        );
        assert_eq!("工具结果", body["messages"][2]["content"]);
    }

    #[test]
    fn user_thinking_and_current_tool_arguments_are_not_removed() {
        let original = json!({"messages":[
            {"role":"user","content":[{"type":"thinking","thinking":"用户提供的资料"}]},
            {"role":"tool","tool_call_id":"call-1","content":[{"type":"thinking","thinking":"工具结果"}]},
            {"role":"assistant","content":"保留正文"}
        ]});
        let mut body = original.clone();
        assert_eq!(0, drop_historical_reasoning(&mut body));
        assert_eq!(original, body);
    }

    #[test]
    fn final_gate_uses_the_agreed_limit_instead_of_the_old_ceiling() {
        let mut body = json!({"messages":[{"role":"user","content":"x".repeat(LIMIT)}]});
        let bytes = serde_json::to_vec(&body).unwrap();
        assert!(bytes.len() > LIMIT);
        assert_eq!(0, drop_historical_reasoning(&mut body));
    }

    #[test]
    fn reduction_reclaims_nested_history_and_reports_only_counts() {
        let mut body = json!({"messages":[
            {"role":"user","content":"当前任务保持不变"},
            {"role":"assistant","content":[
                {"type":"thinking","thinking":"x".repeat(LIMIT)},
                {"type":"redacted_thinking","data":"x".repeat(1024)}
            ],"reasoningContent":"x".repeat(1024)}
        ]});
        let report = prepare(&mut body).unwrap();
        assert_eq!(3, report.reasoning);
        assert!(report.after < report.before);
        assert!(report.after <= LIMIT);
        assert_eq!("当前任务保持不变", body["messages"][0]["content"]);
        let diagnostic = json!({"beforeBytes":report.before,"afterBytes":report.after,"reasoningBlocks":report.reasoning});
        assert_eq!(3, diagnostic.as_object().unwrap().len());
    }

    #[test]
    fn reduction_does_not_claim_that_unmodified_large_text_is_fixed() {
        let mut body = json!({"messages":[{"role":"user","content":"x".repeat(LIMIT + 1)}]});
        let report = prepare(&mut body).unwrap();
        assert_eq!(0, report.reasoning);
        assert!(report.after > LIMIT);
    }

    /// 线上真实出现过的形状（12-09 留存窗口的前几条）：清掉一两成的都不记。
    #[test]
    fn ordinary_drops_are_not_logged() {
        for (before, after) in [(589_225, 503_571), (1_628_123, 1_413_519), (594_552, 508_698), (1_000_000, 999_000)] {
            assert!(!notable(&Report { before, after, reasoning: 88 }), "{before} -> {after}");
        }
        assert!(!notable(&Report { before: 0, after: 0, reasoning: 0 }), "空请求没什么可记");
    }

    #[test]
    fn clearing_half_or_coming_near_the_limit_is_logged() {
        assert!(notable(&Report { before: 473_967, after: 214_862, reasoning: 38 }), "清掉一半以上");
        assert!(notable(&Report { before: 1_000_000, after: 500_000, reasoning: 3 }), "刚好一半也算");
        assert!(!notable(&Report { before: 1_000_000, after: 500_001, reasoning: 3 }), "差一个字节不到一半");
        assert!(notable(&Report { before: LIMIT * 2, after: LIMIT * 9 / 10, reasoning: 0 }), "减完还贴着上限");
        assert!(notable(&Report { before: LIMIT * 2, after: LIMIT + 1, reasoning: 0 }), "减完仍超限");
        assert!(!notable(&Report { before: LIMIT, after: LIMIT * 9 / 10 - 1, reasoning: 0 }), "离上限还远");
    }
}
