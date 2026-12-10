use agent2api_wasm_sdk::{self as sdk, http, json, Value};

#[derive(Default)]
pub struct State {
    pub answer: bool,
    pub done: bool,
    pub finish: bool,
    pub chunks: u64,
    pub max_gap_ms: u64,
    last_chunk_ms: Option<u64>,
}

impl State {
    pub fn chunk(&mut self, now_ms: u64) {
        if let Some(previous) = self.last_chunk_ms {
            self.max_gap_ms = self.max_gap_ms.max(now_ms.saturating_sub(previous));
        }
        self.last_chunk_ms = Some(now_ms);
        self.chunks = self.chunks.saturating_add(1);
    }

    pub fn event(&mut self, value: &Value) {
        self.answer |= crate::errors::has_answer(value);
        self.finish |= value["choices"].as_array().is_some_and(|choices| {
            choices.iter().any(|choice| choice["finish_reason"].is_string())
        });
    }

    pub fn context(&self, now_ms: u64, outcome: &str, read_error: Option<&str>) -> Value {
        json!({
            "diagnostic": "codearts_stream_terminal", "responseSeen": true,
            "answerSeen": self.answer, "doneSeen": self.done, "finishSeen": self.finish,
            "readChunks": self.chunks, "lastChunkAfterMs": self.last_chunk_ms.map(|at| now_ms.saturating_sub(at)),
            "maxChunkGapMs": self.max_gap_ms, "outcome": outcome, "readError": read_error,
        })
    }
}

fn observe_with(state: &State, now_ms: u64, outcome: &str, read_error: Option<&str>, emit: impl FnOnce(Value)) {
    emit(state.context(now_ms, outcome, read_error));
}

#[derive(Default)]
pub struct Metadata {
    pub http_status: u16,
    pub http_version: String,
    pub server: Option<String>,
    pub via: Option<String>,
    pub server_timing: Option<String>,
}

impl Metadata {
    pub fn capture(response: &http::Response) -> Self {
        Self {
            http_status: response.status,
            http_version: response.http_version.clone(),
            server: bounded(response.header_values("server").last()),
            via: bounded(response.header_values("via").last()),
            server_timing: bounded(response.header_values("server-timing").last()),
        }
    }
}

fn observe_outcome(state: &State, now_ms: u64, outcome: &str, read_error: Option<&str>, metadata: Metadata, emit: impl FnOnce(Value)) {
    observe_with(state, now_ms, outcome, read_error, |context| {
        let mut context = context.as_object().cloned().unwrap_or_default();
        context.insert("httpStatus".into(), json!(metadata.http_status));
        context.insert("httpVersion".into(), json!(metadata.http_version));
        for (key, value) in [("server", metadata.server), ("via", metadata.via), ("serverTiming", metadata.server_timing)] {
            if let Some(value) = value { context.insert(key.into(), json!(value)); }
        }
        emit(Value::Object(context));
    });
}

/// 这条终止诊断该用什么级别：出错的才留在默认日志里（warn 桶 1,000 行，留得住）；
/// 正常收尾每个流都有一条，降到 debug，不再把 info 桶的留存窗口压到两小时以内。
pub fn level(outcome: &str, read_error: Option<&str>) -> &'static str {
    if outcome == "success" && read_error.is_none() { "debug" } else { "warn" }
}

pub fn observe_with_metadata(state: &State, now_ms: u64, outcome: &str, read_error: Option<&str>, metadata: Metadata) {
    observe_outcome(state, now_ms, outcome, read_error, metadata, |context| {
        let _ = sdk::host("log", json!({
            "level": level(outcome, read_error), "message": "CodeArts 流式终止诊断", "context": context,
        }));
    });
}

fn bounded(value: Option<&&str>) -> Option<String> {
    value.map(|value| value.chars().take(256).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_outcome_emits_terminal_metadata_once() {
        let mut state = State::default();
        state.chunk(10);
        let mut emitted = Vec::new();
        let metadata = Metadata {
            http_status: 200, http_version: "h1".into(), server: Some("test".into()), via: None,
            server_timing: Some("origin;dur=5".into()),
        };
        observe_outcome(&state, 30, "error", Some("unexpected_eof"), metadata, |value| emitted.push(value));
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0]["httpStatus"], json!(200));
        assert_eq!(emitted[0]["httpVersion"], json!("h1"));
        assert_eq!(emitted[0]["lastChunkAfterMs"], json!(20));
        assert_eq!(emitted[0]["readError"], json!("unexpected_eof"));
        assert!(!emitted[0].to_string().contains("Authorization"));
    }

    #[test]
    fn finished_state_emits_terminal_diagnostic_before_returning() {
        let state = State::default();
        let mut emitted = Vec::new();
        observe_with(&state, 100, "error", Some("unexpected_eof"), |value| emitted.push(value));
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0]["diagnostic"], json!("codearts_stream_terminal"));
    }

    #[test]
    fn failure_before_first_chunk_has_zero_counters_and_no_terminal() {
        let state = State::default();
        let value = state.context(100, "error", Some("unexpected_eof"));
        assert_eq!(value["readChunks"], json!(0));
        assert_eq!(value["doneSeen"], json!(false));
        assert_eq!(value["lastChunkAfterMs"], Value::Null);
    }

    #[test]
    fn normal_done_and_chunk_gaps_are_distinct() {
        let mut state = State::default();
        state.chunk(10);
        state.chunk(40);
        state.chunk(70);
        state.event(&json!({"choices":[{"delta":{"content":"x"}}]}));
        state.event(&json!({"choices":[{"finish_reason":"stop"}]}));
        state.done = true;
        let value = state.context(100, "success", None);
        assert_eq!(value["readChunks"], json!(3));
        assert_eq!(value["maxChunkGapMs"], json!(30));
        assert_eq!(value["lastChunkAfterMs"], json!(30));
        assert_eq!(value["doneSeen"], json!(true));
        assert_eq!(value["finishSeen"], json!(true));
    }

    #[test]
    fn eof_after_data_does_not_gain_a_fake_terminal() {
        let mut state = State::default();
        state.chunk(10);
        let value = state.context(50, "error", Some("unexpected_eof"));
        assert_eq!(value["doneSeen"], json!(false));
        assert_eq!(value["lastChunkAfterMs"], json!(40));
        assert_eq!(value["readError"], json!("unexpected_eof"));
    }

    #[test]
    fn only_failed_terminal_diagnostics_stay_in_the_default_log() {
        assert_eq!(level("success", None), "debug", "正常收尾降到 debug");
        assert_eq!(level("success", Some("unexpected_eof")), "warn", "读失败过就不算正常收尾");
        assert_eq!(level("error", None), "warn");
        assert_eq!(level("error", Some("timeout")), "warn");
        assert_eq!(level("cleanup_error", None), "warn");
    }
}
