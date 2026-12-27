use std::collections::HashMap;
use std::fmt;
use std::io;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.status == 0
    }
}

/// Execução de programas externos sem shell: argumentos nunca são interpretados e segredos só passam por stdin.
#[async_trait]
pub trait CommandRunner: Send + Sync + fmt::Debug {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> io::Result<CommandOutput>;
}

/// PATH fixo para que um PATH herdado não troque `grdctl` ou `systemctl` por outro binário.
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRunner;

#[async_trait]
impl CommandRunner for SystemRunner {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> io::Result<CommandOutput> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env("PATH", SAFE_PATH)
            .env("LC_ALL", "C")
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn()?;
        if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(data).await?;
            pipe.shutdown().await?;
        }
        let output = tokio::time::timeout(TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{program} excedeu o tempo limite"),
                )
            })??;
        Ok(CommandOutput {
            status: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Executor de teste: respostas por linha de comando e registro das chamadas (sem stdin, para não reter segredos).
#[derive(Debug, Default)]
pub struct FakeRunner {
    responses: Mutex<HashMap<String, CommandOutput>>,
    calls: Mutex<Vec<String>>,
    stdin_seen: Mutex<Vec<String>>,
}

impl FakeRunner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn respond(&self, command_line: &str, status: i32, stdout: &str) {
        if let Ok(mut map) = self.responses.lock() {
            map.insert(
                command_line.to_owned(),
                CommandOutput {
                    status,
                    stdout: stdout.to_owned(),
                    stderr: String::new(),
                },
            );
        }
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().map(|c| c.clone()).unwrap_or_default()
    }

    /// Nomes dos comandos que receberam stdin (o conteúdo não é guardado).
    pub fn stdin_commands(&self) -> Vec<String> {
        self.stdin_seen
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default()
    }
}

#[async_trait]
impl CommandRunner for FakeRunner {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> io::Result<CommandOutput> {
        let line = std::iter::once(program)
            .chain(args.iter().copied())
            .collect::<Vec<_>>()
            .join(" ");
        if let Ok(mut calls) = self.calls.lock() {
            calls.push(line.clone());
        }
        if stdin.is_some()
            && let Ok(mut seen) = self.stdin_seen.lock()
        {
            seen.push(line.clone());
        }
        let response = self
            .responses
            .lock()
            .ok()
            .and_then(|m| m.get(&line).cloned());
        Ok(response.unwrap_or(CommandOutput {
            status: 127,
            stdout: String::new(),
            stderr: format!("sem resposta simulada para: {line}"),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn system_runner_does_not_use_a_shell() {
        let out = SystemRunner
            .run("echo", &["$HOME", ";", "id"], None)
            .await
            .unwrap();
        assert!(out.success());
        assert_eq!(out.stdout.trim(), "$HOME ; id");
    }

    #[tokio::test]
    async fn system_runner_passes_stdin() {
        let out = SystemRunner
            .run("cat", &[], Some(b"segredo\n"))
            .await
            .unwrap();
        assert_eq!(out.stdout, "segredo\n");
    }

    #[tokio::test]
    async fn fake_runner_records_calls() {
        let fake = FakeRunner::new();
        fake.respond("rpm -q krdp", 0, "6.7.4");
        assert_eq!(
            fake.run("rpm", &["-q", "krdp"], None).await.unwrap().stdout,
            "6.7.4"
        );
        assert_eq!(
            fake.run("rpm", &["-q", "x"], None).await.unwrap().status,
            127
        );
        assert_eq!(fake.calls(), ["rpm -q krdp", "rpm -q x"]);
    }
}
