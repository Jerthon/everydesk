use std::io::{ErrorKind, Read, Write};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::json;

use crate::scenario::{Command, Scenario};

const MAX_LINE: usize = 64 * 1024;

#[derive(Debug)]
pub struct Outcome {
    pub steps_acknowledged: usize,
    pub failure: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Ack {
    id: Option<u64>,
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

struct Link<P> {
    port: P,
    pending: Vec<u8>,
}

impl<P: Read + Write> Link<P> {
    fn send(&mut self, id: u64, command: &Command) -> Result<()> {
        let mut message = serde_json::to_value(command)?;
        message["id"] = json!(id);
        let mut line = serde_json::to_vec(&message)?;
        line.push(b'\n');
        self.port
            .write_all(&line)
            .context("escrevendo no emulador")?;
        self.port.flush().context("escrevendo no emulador")
    }

    // Linhas com outro id são respostas atrasadas de um ciclo anterior e são descartadas.
    fn wait_ack(&mut self, id: u64, deadline: Instant) -> Result<Option<Ack>> {
        loop {
            while let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.pending.drain(..=pos).collect();
                if let Ok(ack) = serde_json::from_slice::<Ack>(&line)
                    && ack.id == Some(id)
                {
                    return Ok(Some(ack));
                }
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            let mut buf = [0u8; 512];
            match self.port.read(&mut buf) {
                Ok(n) => self.pending.extend_from_slice(&buf[..n]),
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                    ) => {}
                Err(err) => return Err(err).context("lendo do emulador"),
            }
            if self.pending.len() > MAX_LINE {
                bail!("emulador enviou mais de {MAX_LINE} bytes sem quebra de linha");
            }
        }
    }
}

pub fn run<P: Read + Write>(
    port: P,
    scenario: &Scenario,
    ack_timeout: Duration,
    log: &mut dyn Write,
) -> Result<Outcome> {
    let mut link = Link {
        port,
        pending: Vec::new(),
    };
    // O ping inicial descarta lixo da serial e prova que o firmware responde
    // antes de qualquer horário do cenário começar a contar.
    link.send(0, &Command::Ping)?;
    if link.wait_ack(0, Instant::now() + ack_timeout)?.is_none() {
        bail!("o emulador não respondeu ao ping inicial em {ack_timeout:?}");
    }

    let start = Instant::now();
    let mut outcome = Outcome {
        steps_acknowledged: 0,
        failure: None,
    };
    for (index, step) in scenario.steps.iter().enumerate() {
        let id = index as u64 + 1;
        thread::sleep(
            (start + Duration::from_millis(step.at_ms)).saturating_duration_since(Instant::now()),
        );
        let sent = start.elapsed();
        let sent_unix_ms = unix_ms();
        link.send(id, &step.command)?;
        let ack = link.wait_ack(id, Instant::now() + ack_timeout)?;
        let acked = start.elapsed();
        let error = match &ack {
            Some(a) if a.ok => None,
            Some(a) => Some(
                a.error
                    .clone()
                    .unwrap_or_else(|| "falha sem detalhe".into()),
            ),
            None => Some(format!("sem confirmação em {ack_timeout:?}")),
        };
        // Só o nome do comando: o conteúdo já está no cenário versionado.
        let entry = json!({
            "step": index,
            "cmd": step.command.name(),
            "at_ms": step.at_ms,
            "sent_offset_ms": sent.as_millis() as u64,
            "acked_offset_ms": acked.as_millis() as u64,
            "lag_ms": (sent.as_millis() as u64).saturating_sub(step.at_ms),
            "sent_unix_ms": sent_unix_ms,
            "ok": error.is_none(),
            "error": error,
        });
        writeln!(log, "{entry}").context("gravando log")?;
        match error {
            None => outcome.steps_acknowledged += 1,
            Some(err) => {
                outcome.failure = Some(format!("passo {index} ({}): {err}", step.command.name()));
                break;
            }
        }
    }
    // Sempre soltar tudo no fim, com ou sem falha: tecla ou botão presos
    // contaminariam o próximo ciclo da bancada.
    let release_id = scenario.steps.len() as u64 + 1;
    link.send(release_id, &Command::ReleaseAll)?;
    if link
        .wait_ack(release_id, Instant::now() + ack_timeout)?
        .is_none_or(|a| !a.ok)
        && outcome.failure.is_none()
    {
        outcome.failure = Some("release_all final não confirmado".into());
    }
    Ok(outcome)
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use crate::scenario::parse;

    #[derive(Default)]
    struct FakeEmulator {
        received: Vec<serde_json::Value>,
        partial: Vec<u8>,
        replies: VecDeque<u8>,
        fail_cmd: Option<&'static str>,
        silent: bool,
        stale_before_each: bool,
    }

    impl Write for FakeEmulator {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.partial.extend_from_slice(buf);
            while let Some(pos) = self.partial.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.partial.drain(..=pos).collect();
                let message: serde_json::Value = serde_json::from_slice(&line).unwrap();
                if !self.silent {
                    if self.stale_before_each {
                        self.replies.extend(b"{\"id\": 999, \"ok\": false}\nlixo\n");
                    }
                    let ok = Some(message["cmd"].as_str().unwrap()) != self.fail_cmd;
                    let reply = json!({"id": message["id"], "ok": ok, "error": (!ok).then_some("tecla desconhecida")});
                    self.replies.extend(format!("{reply}\n").into_bytes());
                }
                self.received.push(message);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Read for FakeEmulator {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.replies.is_empty() {
                return Err(ErrorKind::TimedOut.into());
            }
            let n = buf.len().min(self.replies.len());
            for (dst, src) in buf.iter_mut().zip(self.replies.drain(..n)) {
                *dst = src;
            }
            Ok(n)
        }
    }

    fn scenario() -> Scenario {
        parse(
            r#"{"name": "t", "steps": [
                {"at_ms": 0, "command": {"cmd": "type", "text": "teste sintetico"}},
                {"at_ms": 5, "command": {"cmd": "move", "dx": 10, "dy": -10}},
                {"at_ms": 10, "command": {"cmd": "click", "button": "right"}},
                {"at_ms": 15, "command": {"cmd": "scroll", "amount": -2}}
            ]}"#,
        )
        .unwrap()
    }

    fn commands(fake: &FakeEmulator) -> Vec<&str> {
        fake.received
            .iter()
            .map(|m| m["cmd"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn executa_todos_os_passos_e_solta_tudo_no_fim() {
        let mut fake = FakeEmulator::default();
        let mut log = Vec::new();
        let outcome = run(&mut fake, &scenario(), Duration::from_millis(200), &mut log).unwrap();
        assert!(outcome.failure.is_none());
        assert_eq!(outcome.steps_acknowledged, 4);
        assert_eq!(
            commands(&fake),
            vec!["ping", "type", "move", "click", "scroll", "release_all"]
        );
        assert_eq!(fake.received[1]["id"], 1);
        let lines: Vec<serde_json::Value> = String::from_utf8(log)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 4);
        assert!(lines.iter().all(|l| l["ok"] == true));
        assert!(lines[3]["sent_offset_ms"].as_u64().unwrap() >= 15);
        assert!(
            !String::from_utf8_lossy(&serde_json::to_vec(&lines).unwrap()).contains("sintetico")
        );
    }

    #[test]
    fn falha_no_firmware_interrompe_e_ainda_solta_tudo() {
        let mut fake = FakeEmulator {
            fail_cmd: Some("click"),
            ..Default::default()
        };
        let outcome = run(
            &mut fake,
            &scenario(),
            Duration::from_millis(200),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(outcome.steps_acknowledged, 2);
        assert!(outcome.failure.unwrap().contains("click"));
        assert_eq!(commands(&fake).last(), Some(&"release_all"));
        assert!(!commands(&fake).contains(&"scroll"));
    }

    #[test]
    fn ignora_respostas_atrasadas_e_lixo() {
        let mut fake = FakeEmulator {
            stale_before_each: true,
            ..Default::default()
        };
        let outcome = run(
            &mut fake,
            &scenario(),
            Duration::from_millis(200),
            &mut Vec::new(),
        )
        .unwrap();
        assert!(outcome.failure.is_none());
    }

    #[test]
    fn emulador_mudo_e_erro() {
        let mut fake = FakeEmulator {
            silent: true,
            ..Default::default()
        };
        let err = run(
            &mut fake,
            &scenario(),
            Duration::from_millis(30),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("ping inicial"));
    }
}
