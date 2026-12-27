//! Medição real em loopback, sem netem: valida o caminho completo (servidor, motor, marcadores e
//! estatísticas) sem precisar de namespace.

// Código de teste fora de funções `#[test]`, onde o `allow-unwrap-in-tests` do clippy não alcança.
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

/// O servidor é de outro workspace (`lab/netbench-server`): o teste usa o binário indicado em
/// `NETBENCH_SERVER` ou o que estiver ao lado do `ed-netbench`, e avisa quando não há nenhum.
fn server() -> Option<PathBuf> {
    let path = std::env::var_os("NETBENCH_SERVER")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_BIN_EXE_ed-netbench")).with_file_name("ed-netbench-server")
        });
    if path.is_file() {
        Some(path)
    } else {
        eprintln!("ignorado: compile lab/netbench-server ou defina NETBENCH_SERVER");
        None
    }
}

#[test]
fn probe_without_netem_measures_frames_and_input() {
    let Some(server) = server() else {
        return;
    };
    let output = Command::new(env!("CARGO_BIN_EXE_ed-netbench"))
        .args(["probe", "--duration-secs", "2", "--server-bin"])
        .arg(server)
        .output()
        .expect("executar ed-netbench");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    let result: Value =
        serde_json::from_str(text.lines().last().expect("JSON")).expect("JSON válido");
    assert_eq!(result["connected"], true, "{result}");
    assert_eq!(result["netem_applied"], false);
    assert!(result["frames"].as_u64().unwrap() >= 10, "{result}");
    assert!(
        result["input_latency_ms"]["samples"].as_u64().unwrap() >= 3,
        "{result}"
    );
    assert!(
        result["frame_latency_ms"]["p95"].as_f64().unwrap() < 1000.0,
        "{result}"
    );
}

/// Exige namespaces de usuário (`unshare -rn`); rode de propósito com `--ignored`.
#[test]
#[ignore = "precisa de namespaces de usuário habilitados"]
fn run_applies_profile_inside_namespace() {
    let Some(server) = server() else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_ed-netbench"))
        .args(["run", "--only", "rtt-100", "--duration-secs", "2", "--out"])
        .arg(out.path())
        .arg("--server-bin")
        .arg(server)
        .status()
        .unwrap();
    assert!(status.success());
    let report: Value =
        serde_json::from_str(&std::fs::read_to_string(out.path().join("netbench.json")).unwrap())
            .unwrap();
    let result = &report["results"][0];
    assert_eq!(result["connected"], true, "{result}");
    // RTT de 100 ms: nenhum input volta em menos de um RTT.
    assert!(
        result["input_latency_ms"]["p50"].as_f64().unwrap() >= 100.0,
        "{result}"
    );
    assert!(out.path().join("netbench.csv").exists());
}
