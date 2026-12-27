//! Medidas do transporte pelo kernel (TCP_INFO): RTT, variação e retransmissões, sem depender de
//! o servidor informar a característica de rede.

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct TcpCounters {
    pub rtt_ms: f32,
    pub rttvar_ms: f32,
    total_retrans: u32,
    snd_mss: u32,
}

impl TcpCounters {
    /// Retransmissões sobre segmentos estimados no intervalo, em %: proxy de perda no caminho.
    pub fn loss_pct_since(&self, before: &TcpCounters, bytes_sent: u64) -> Option<f32> {
        let mss = u64::from(self.snd_mss.max(536));
        let segments = bytes_sent.div_ceil(mss);
        if segments == 0 {
            return Some(0.0);
        }
        let retrans = self.total_retrans.saturating_sub(before.total_retrans);
        Some((retrans as f32 / segments as f32 * 100.0).min(100.0))
    }
}

#[cfg(target_os = "linux")]
pub(super) fn tcp_counters(fd: i32) -> Option<TcpCounters> {
    if fd < 0 {
        return None;
    }
    // SAFETY: `tcp_info` é POD; o kernel preenche até `len` bytes e devolve o tamanho usado.
    unsafe {
        let mut info: libc::tcp_info = std::mem::zeroed();
        let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::tcp_info>()).ok()?;
        let rc = libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast(),
            &mut len,
        );
        if rc != 0 {
            return None;
        }
        Some(TcpCounters {
            rtt_ms: info.tcpi_rtt as f32 / 1000.0,
            rttvar_ms: info.tcpi_rttvar as f32 / 1000.0,
            total_retrans: info.tcpi_total_retrans,
            snd_mss: info.tcpi_snd_mss,
        })
    }
}

/// Fora do Linux o RTT vem só do autodetect do servidor.
#[cfg(not(target_os = "linux"))]
pub(super) fn tcp_counters(_fd: i32) -> Option<TcpCounters> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loss_is_retransmissions_over_estimated_segments() {
        let before = TcpCounters {
            rtt_ms: 10.0,
            rttvar_ms: 1.0,
            total_retrans: 10,
            snd_mss: 1000,
        };
        let now = TcpCounters {
            total_retrans: 13,
            ..before
        };
        let loss = now.loss_pct_since(&before, 100_000).unwrap();
        assert!((loss - 3.0).abs() < 0.01);
        assert_eq!(now.loss_pct_since(&before, 0), Some(0.0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_rtt_from_a_real_loopback_socket() {
        use std::os::fd::AsRawFd as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let counters = tcp_counters(client.as_raw_fd()).expect("TCP_INFO no loopback");
        assert!(counters.rtt_ms >= 0.0);
        assert!(tcp_counters(-1).is_none());
    }
}
