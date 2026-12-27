//! Plataforma sem som neste motor: os canais nem são pedidos ao host.

use std::convert::Infallible;

use super::Pcm;

pub(in crate::iron) const AVAILABLE: bool = false;

const MISSING: &str = "este motor não toca som nem grava nesta plataforma";

pub(super) struct Output(Infallible);

impl Output {
    pub(super) fn open(_format: Pcm) -> Result<Self, String> {
        Err(MISSING.to_owned())
    }

    pub(super) fn write(&mut self, _pcm: &[i16]) -> Result<(), String> {
        match self.0 {}
    }
}

pub(super) struct Input(Infallible);

impl Input {
    pub(super) fn open(_rate: u32) -> Result<Self, String> {
        Err(MISSING.to_owned())
    }

    pub(super) fn read(&mut self, _mono: &mut [i16]) -> Result<(), String> {
        match self.0 {}
    }
}
