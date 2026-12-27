//! Câmera do build de teste: o padrão de duas cores do `everydesk-rdpecam`, no ritmo da câmera, que o
//! servidor de teste confere depois da conversão. Nenhum dispositivo da máquina é aberto.

use std::io;
use std::time::{Duration, Instant};

use everydesk_rdpecam::{Format, MediaType, test_pattern};

use super::{Capture, Source};

pub(super) struct Pattern;

impl Source for Pattern {
    fn name(&self) -> String {
        "Câmera de teste do EveryDesk".to_owned()
    }

    fn media_types(&mut self) -> Vec<MediaType> {
        vec![MediaType::new(
            Format::YUY2,
            test_pattern::WIDTH,
            test_pattern::HEIGHT,
            test_pattern::FPS,
        )]
    }

    fn start(&mut self, _media: &MediaType) -> io::Result<Box<dyn Capture>> {
        Ok(Box::new(Paced {
            frame: test_pattern::yuy2(),
            next: Instant::now(),
        }))
    }
}

struct Paced {
    frame: Vec<u8>,
    next: Instant,
}

impl Capture for Paced {
    fn next(&mut self, frame: &mut Vec<u8>, wait: Duration) -> io::Result<bool> {
        let now = Instant::now();
        if self.next > now + wait {
            std::thread::sleep(wait);
            return Ok(false);
        }
        std::thread::sleep(self.next.saturating_duration_since(now));
        self.next += Duration::from_secs(1) / test_pattern::FPS;
        frame.clone_from(&self.frame);
        Ok(true)
    }
}
