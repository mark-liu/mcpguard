//! Golden-baseline dump for engine parity. Run explicitly:
//! GOLDEN_IN=samples.jsonl GOLDEN_OUT=out.jsonl cargo test --release golden_dump -- --ignored

use crate::scan::enforce::{collect_texts, in_place_redaction, redaction_notice};
use crate::scan::engine::{Engine, Result, Verdict};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, BufWriter, Write};

fn sha(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}

fn view(r: &Result) -> Value {
    let matches: Vec<Value> = r
        .matches
        .iter()
        .map(|m| json!([m.pattern_id, m.category, m.severity, m.text, m.offset]))
        .collect();
    json!({"verdict": r.verdict.as_str(), "score": r.score, "matches": matches})
}

#[test]
#[ignore = "needs GOLDEN_IN / GOLDEN_OUT"]
fn golden_dump() {
    let input = std::env::var("GOLDEN_IN").expect("GOLDEN_IN");
    let output = std::env::var("GOLDEN_OUT").expect("GOLDEN_OUT");
    let engines: Vec<_> = ["low", "medium", "high"]
        .iter()
        .map(|s| (*s, Engine::new(s)))
        .collect();
    let mut out = BufWriter::new(std::fs::File::create(output).unwrap());

    for line in BufReader::new(std::fs::File::open(input).unwrap()).lines() {
        let sample: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let id = sample["id"].as_str().unwrap();
        let texts: Vec<String> = sample["texts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap().to_owned())
            .collect();
        let content: Vec<Value> = texts
            .iter()
            .map(|t| json!({"type": "text", "text": t}))
            .collect();
        let resp = json!({"content": content});
        for (sens, engine) in &engines {
            let per_text: Vec<Value> = texts.iter().map(|t| view(&engine.scan(t))).collect();
            let agg = engine.aggregate_scan(&collect_texts(Some(&resp)));
            let (in_place, notice) = if agg.verdict == Verdict::Block {
                let ip = in_place_redaction(engine, Some(&resp), &agg).map(|ip| {
                    json!({"kind": format!("{:?}", ip.kind), "spans": ip.spans,
                           "resp_sha256": sha(&ip.resp.to_string())})
                });
                (ip, Some(sha(&redaction_notice("golden", &agg))))
            } else {
                (None, None)
            };
            let row = json!({"id": id, "sens": sens, "per_text": per_text, "aggregate": view(&agg),
                             "in_place": in_place, "notice_sha256": notice});
            writeln!(out, "{row}").unwrap();
        }
    }
    out.flush().unwrap();
}
