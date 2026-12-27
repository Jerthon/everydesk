//! Aparelho do build de teste, no ritmo do relógio: nenhum teste toca som nem abre o microfone da máquina
//! (SPEC §6.18). O alto-falante guarda o que tocaria; o microfone é o tom de 1 kHz em meia escala que o
//! servidor de teste confere, igual ao do outro motor.

use std::f32::consts::TAU;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use super::Pcm;
use crate::testing::PLAYED_SOUND;

pub(in crate::iron) const AVAILABLE: bool = true;

const TONE_HZ: f32 = 1000.0;
const TONE_PEAK: f32 = 16384.0;

struct Pace {
    rate: u32,
    next: Instant,
}

impl Pace {
    fn new(rate: u32) -> Self {
        Self {
            rate,
            next: Instant::now(),
        }
    }

    fn wait(&mut self, frames: usize) {
        self.next += Duration::from_secs_f64(frames as f64 / f64::from(self.rate));
        std::thread::sleep(self.next.saturating_duration_since(Instant::now()));
    }
}

pub(super) struct Output {
    format: Pcm,
    pace: Pace,
}

impl Output {
    pub(super) fn open(format: Pcm) -> Result<Self, String> {
        Ok(Self {
            format,
            pace: Pace::new(format.rate),
        })
    }

    pub(super) fn write(&mut self, pcm: &[i16]) -> Result<(), String> {
        PLAYED_SOUND
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(pcm.iter().step_by(self.format.channels()));
        self.pace.wait(pcm.len() / self.format.channels());
        Ok(())
    }
}

pub(super) struct Input {
    pace: Pace,
    phase: f32,
}

impl Input {
    pub(super) fn open(rate: u32) -> Result<Self, String> {
        Ok(Self {
            pace: Pace::new(rate),
            phase: 0.0,
        })
    }

    pub(super) fn read(&mut self, mono: &mut [i16]) -> Result<(), String> {
        for sample in mono.iter_mut() {
            *sample = (self.phase.sin() * TONE_PEAK) as i16;
            self.phase = (self.phase + TAU * TONE_HZ / self.pace.rate as f32) % TAU;
        }
        self.pace.wait(mono.len());
        Ok(())
    }
}
