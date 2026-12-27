//! Parser de Server-Sent Events do stream do Control Plane. Arquivo autocontido (só `std`) para o
//! alvo de fuzzing incluí-lo diretamente (T-413).

/// Teto do que fica pendente entre blocos: um proxy ou CP defeituoso que nunca manda `\n` não pode
/// fazer o agente crescer sem limite.
pub const MAX_PENDING_BYTES: usize = 1024 * 1024;

/// Parser incremental de Server-Sent Events: devolve (evento, dados) a cada bloco completo.
#[derive(Debug, Default)]
pub struct SseParser {
    buffer: String,
    event: Option<String>,
    data: Vec<String>,
    data_bytes: usize,
}

impl SseParser {
    pub fn push(&mut self, chunk: &str) -> Vec<(String, String)> {
        self.buffer.push_str(chunk);
        let mut out = Vec::new();
        while let Some(pos) = self.buffer.find('\n') {
            let line: String = self.buffer.drain(..=pos).collect();
            let line = line.trim_end_matches(['\n', '\r']);
            if line.is_empty() {
                if !self.data.is_empty() {
                    out.push((
                        self.event.take().unwrap_or_else(|| "message".to_owned()),
                        self.data.join("\n"),
                    ));
                }
                self.event = None;
                self.data.clear();
                self.data_bytes = 0;
            } else if let Some(rest) = line.strip_prefix("event:") {
                self.event = Some(rest.trim_start().to_owned());
            } else if let Some(rest) = line.strip_prefix("data:") {
                let value = rest.strip_prefix(' ').unwrap_or(rest);
                self.data_bytes += value.len();
                self.data.push(value.to_owned());
            }
            // Comentários (`:`), `id:` e `retry:` não carregam estado que o agente use.
        }
        if self.buffer.len() + self.data_bytes > MAX_PENDING_BYTES {
            // Evento grande demais é descartado inteiro: entregar só parte dele seria pior.
            *self = Self::default();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_pending_event_is_dropped() {
        let mut p = SseParser::default();
        let big = "x".repeat(MAX_PENDING_BYTES + 1);
        assert!(p.push(&format!("data: {big}\n")).is_empty());
        assert!(p.push("\n").is_empty());
        assert!(p.push(&big).is_empty());
        assert!(p.push("x").is_empty());
        assert_eq!(
            p.push("\ndata: ok\n\n"),
            vec![("message".to_owned(), "ok".to_owned())]
        );
    }
}
