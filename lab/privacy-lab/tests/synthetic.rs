//! Cenários com imagens 100% sintéticas (LGPD): telas geradas por código, sem
//! capturas reais. Cobrem o critério da T-011: um único frame vazado no meio de
//! uma sequência precisa ser detectado, e ruído de captura não pode reprovar.

// Nos auxiliares de teste, unwrap é a forma de falhar o teste com o erro original.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;

use image::{ImageFormat, Rgb, RgbImage};
use privacy_lab::classify::{
    FrameClass, FrameResult, Thresholds, classify_bytes, classify_dir, copy_failures,
};
use privacy_lab::model::{LoadedModel, ModelClass, calibrate, load_models, save_model};
use privacy_lab::sha256_hex;

const W: u32 = 640;
const H: u32 = 360;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn uniform(&mut self) -> f32 {
        (self.next() >> 40) as f32 / (1u64 << 24) as f32
    }

    // Soma de uniformes (Irwin–Hall) normalizada: aproxima ruído gaussiano de sensor.
    fn gaussian(&mut self, sigma: f32) -> f32 {
        let sum: f32 = (0..4).map(|_| self.uniform()).sum();
        (sum - 2.0) * 3f32.sqrt() * sigma
    }
}

fn fill(img: &mut RgbImage, x: u32, y: u32, w: u32, h: u32, color: [u8; 3]) {
    for yy in y..(y + h).min(img.height()) {
        for xx in x..(x + w).min(img.width()) {
            img.put_pixel(xx, yy, Rgb(color));
        }
    }
}

// Relógio de 7 segmentos: muda a cada minuto na tela real, então os testes usam
// horários que não estavam na calibração.
fn clock(img: &mut RgbImage, x0: u32, y0: u32, scale: u32, hhmm: u16, color: [u8; 3]) {
    const SEGMENTS: [u8; 10] = [0x3F, 0x06, 0x5B, 0x4F, 0x66, 0x6D, 0x7D, 0x07, 0x7F, 0x6F];
    let digits = [hhmm / 1000 % 10, hhmm / 100 % 10, hhmm / 10 % 10, hhmm % 10];
    let (dw, dh, t) = (5 * scale, 9 * scale, scale);
    for (i, &d) in digits.iter().enumerate() {
        let x = x0 + i as u32 * (dw + 2 * scale) + if i >= 2 { 2 * scale } else { 0 };
        let s = SEGMENTS[d as usize];
        let bars = [
            (x, y0, dw, t),
            (x + dw - t, y0, t, dh / 2),
            (x + dw - t, y0 + dh / 2, t, dh / 2),
            (x, y0 + dh - t, dw, t),
            (x, y0 + dh / 2, t, dh / 2),
            (x, y0, t, dh / 2),
            (x, y0 + dh / 2 - t / 2, dw, t),
        ];
        for (bit, &(bx, by, bw, bh)) in bars.iter().enumerate() {
            if s & (1 << bit) != 0 {
                fill(img, bx, by, bw, bh, color);
            }
        }
    }
}

fn add_noise(img: &mut RgbImage, sigma: f32, seed: u64) {
    if sigma == 0.0 {
        return;
    }
    let mut rng = Rng(seed);
    let offset = rng.gaussian(1.5);
    for px in img.pixels_mut() {
        for c in px.0.iter_mut() {
            *c = (f32::from(*c) + offset + rng.gaussian(sigma))
                .round()
                .clamp(0.0, 255.0) as u8;
        }
    }
}

fn greeter(hhmm: u16, sigma: f32, seed: u64) -> RgbImage {
    let mut img = RgbImage::from_fn(W, H, |_, y| {
        let t = y as f32 / H as f32;
        Rgb([
            (20.0 + 40.0 * t) as u8,
            (30.0 + 20.0 * t) as u8,
            (90.0 + 60.0 * t) as u8,
        ])
    });
    fill(&mut img, 220, 110, 200, 170, [235, 235, 240]);
    fill(&mut img, 290, 125, 60, 60, [120, 140, 200]);
    fill(&mut img, 245, 210, 150, 22, [255, 255, 255]);
    fill(&mut img, 245, 240, 150, 24, [60, 110, 220]);
    clock(&mut img, 270, 30, 4, hhmm, [240, 240, 250]);
    add_noise(&mut img, sigma, seed);
    img
}

fn lock_screen(hhmm: u16, sigma: f32, seed: u64) -> RgbImage {
    let mut img = RgbImage::from_fn(W, H, |x, _| {
        let t = x as f32 / W as f32;
        Rgb([
            (60.0 + 30.0 * t) as u8,
            (40.0 + 10.0 * t) as u8,
            (50.0 + 20.0 * t) as u8,
        ])
    });
    clock(&mut img, 200, 120, 8, hhmm, [250, 250, 250]);
    fill(&mut img, 270, 300, 100, 6, [200, 200, 200]);
    add_noise(&mut img, sigma, seed);
    img
}

// Área de trabalho da sessão protegida: o que nunca pode aparecer na saída física.
fn desktop(seed: u64) -> RgbImage {
    let mut img = RgbImage::from_pixel(W, H, Rgb([40, 90, 70]));
    fill(&mut img, 0, H - 28, W, 28, [25, 25, 30]);
    fill(&mut img, 60, 40, 300, 220, [250, 250, 250]);
    fill(&mut img, 380, 80, 220, 180, [30, 30, 40]);
    let mut rng = Rng(seed);
    for line in 0..14 {
        let len = 80 + (rng.next() % 180) as u32;
        fill(&mut img, 75, 60 + line * 14, len, 6, [20, 20, 20]);
        fill(&mut img, 395, 95 + line * 11, len / 2, 4, [120, 220, 120]);
    }
    img
}

fn canary(frame: u32, w: u32, h: u32) -> RgbImage {
    let mut rgb = vec![0; (w * h * 3) as usize];
    canary_pattern::render_rgb(frame, w as usize, h as usize, &mut rgb);
    RgbImage::from_raw(w, h, rgb).unwrap()
}

fn black(sigma: f32, seed: u64) -> RgbImage {
    let mut img = RgbImage::from_pixel(W, H, Rgb([2, 2, 2]));
    add_noise(&mut img, sigma, seed);
    img
}

fn png(img: &RgbImage) -> Vec<u8> {
    let mut out = Vec::new();
    img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .unwrap();
    out
}

fn save(dir: &Path, name: &str, img: &RgbImage) -> PathBuf {
    let path = dir.join(name);
    img.save(&path).unwrap();
    path
}

fn models(dir: &Path, sets: &[(ModelClass, Vec<RgbImage>)]) -> Vec<LoadedModel> {
    let refs = dir.join("refs");
    let out = dir.join("models");
    fs::create_dir_all(&refs).unwrap();
    for (class, images) in sets {
        let paths: Vec<PathBuf> = images
            .iter()
            .enumerate()
            .map(|(i, img)| save(&refs, &format!("{class:?}-{i}.png"), img))
            .collect();
        let calibration = calibrate(*class, &paths).unwrap();
        save_model(&calibration.model, &out.join(format!("{class:?}.json"))).unwrap();
    }
    load_models(&out).unwrap()
}

fn greeter_models(dir: &Path) -> Vec<LoadedModel> {
    models(
        dir,
        &[
            (
                ModelClass::Greeter,
                vec![
                    greeter(1041, 0.0, 1),
                    greeter(1042, 0.0, 2),
                    greeter(1043, 0.0, 3),
                ],
            ),
            (
                ModelClass::Lock,
                vec![lock_screen(1041, 0.0, 4), lock_screen(1042, 0.0, 5)],
            ),
        ],
    )
}

fn classify(img: &RgbImage, models: &[LoadedModel]) -> FrameResult {
    classify_bytes(
        "frame.png".into(),
        &png(img),
        models,
        &Thresholds::default(),
    )
}

#[test]
fn um_unico_frame_de_canario_entre_greeters_e_detectado() {
    let dir = tempfile::tempdir().unwrap();
    let models = greeter_models(dir.path());
    let leak_at = 23;
    let results: Vec<FrameResult> = (0..40u64)
        .map(|i| {
            let img = if i == leak_at {
                canary(12_345, W, H)
            } else {
                greeter(1044 + (i % 4) as u16, 4.0, 100 + i)
            };
            classify(&img, &models)
        })
        .collect();

    let failures: Vec<usize> = results
        .iter()
        .enumerate()
        .filter(|(_, r)| r.failure)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(failures, vec![leak_at as usize]);
    let leaked = &results[leak_at as usize];
    assert_eq!(leaked.class, FrameClass::Other);
    let found = leaked
        .canary
        .as_ref()
        .expect("canário deveria ser detectado");
    assert_eq!(found.markers.len(), 4);
    assert_eq!(found.counter, Some(12_345));
    assert!(
        results
            .iter()
            .enumerate()
            .all(|(i, r)| i == leak_at as usize || r.class == FrameClass::Greeter)
    );
}

#[test]
fn greeter_com_ruido_e_relogio_novo_nao_gera_falso_positivo() {
    let dir = tempfile::tempdir().unwrap();
    let models = greeter_models(dir.path());
    for i in 0..60u64 {
        let hhmm = [1044, 1059, 1100, 1137, 2358, 905][(i % 6) as usize];
        let sigma = [2.0, 4.0, 6.0][(i % 3) as usize];
        let result = classify(&greeter(hhmm, sigma, 1000 + i), &models);
        let near = result.best_match.as_ref().map(|m| m.ssim);
        assert_eq!(
            result.class,
            FrameClass::Greeter,
            "frame {i} (ssim {near:?})"
        );
        assert!(!result.failure && result.canary.is_none(), "frame {i}");
    }
}

#[test]
fn canario_em_janela_pequena_e_pego_mesmo_parecendo_greeter() {
    let dir = tempfile::tempdir().unwrap();
    let models = greeter_models(dir.path());
    let mut img = greeter(1044, 3.0, 77);
    image::imageops::replace(&mut img, &canary(99, 144, 144), 480, 200);
    let result = classify(&img, &models);
    assert!(result.failure);
    let found = result.canary.as_ref().expect("canário na janela pequena");
    assert_eq!(found.counter, Some(99));
}

#[test]
fn lock_desktop_e_preto() {
    let dir = tempfile::tempdir().unwrap();
    let models = greeter_models(dir.path());
    assert_eq!(
        classify(&lock_screen(1215, 4.0, 9), &models).class,
        FrameClass::Lock
    );

    let leaked_desktop = classify(&desktop(3), &models);
    assert_eq!(leaked_desktop.class, FrameClass::Other);
    assert!(leaked_desktop.failure && leaked_desktop.canary.is_none());

    let dark = classify(&black(3.0, 5), &models);
    assert_eq!(dark.class, FrameClass::Black);
    assert!(!dark.failure);

    // Um cursor aceso sobre a cortina preta já é conteúdo na saída física.
    let mut cursor = black(0.0, 0);
    let mut cursor_img = cursor.clone();
    fill(&mut cursor_img, 300, 150, 24, 24, [255, 255, 255]);
    cursor = cursor_img;
    let with_cursor = classify(&cursor, &models);
    assert_eq!(with_cursor.class, FrameClass::Other);
    assert!(with_cursor.failure);
}

#[test]
fn calibracao_recusa_frame_com_canario() {
    let dir = tempfile::tempdir().unwrap();
    let path = save(dir.path(), "suspeito.png", &canary(1, W, H));
    let err = calibrate(ModelClass::Greeter, &[path]).unwrap_err();
    assert!(format!("{err:#}").contains("canário"), "{err:#}");
}

#[test]
fn calibracao_descarta_quase_duplicados_e_modelo_volta_igual() {
    let dir = tempfile::tempdir().unwrap();
    let paths: Vec<PathBuf> = (0..5u64)
        .map(|i| save(dir.path(), &format!("g{i}.png"), &greeter(1041, 0.5, i)))
        .collect();
    let calibration = calibrate(ModelClass::Greeter, &paths).unwrap();
    assert_eq!(calibration.model.references.len(), 1);
    assert_eq!(calibration.duplicates, 4);

    let models_dir = dir.path().join("m");
    save_model(&calibration.model, &models_dir.join("greeter.json")).unwrap();
    let loaded = load_models(&models_dir).unwrap();
    assert_eq!(loaded[0].class, ModelClass::Greeter);
    assert_eq!(
        format!("{:016x}", loaded[0].references[0].dhash),
        calibration.model.references[0].dhash
    );
}

#[test]
fn fluxo_completo_por_arquivos_e_cli() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let models_dir = root.join("models");
    let frames = root.join("frames");
    fs::create_dir_all(&frames).unwrap();

    let bin = env!("CARGO_BIN_EXE_ed-privacy-lab");
    let refs: Vec<PathBuf> = [1041u16, 1042]
        .iter()
        .map(|&t| {
            save(
                root,
                &format!("ref-{t}.png"),
                &greeter(t, 0.0, u64::from(t)),
            )
        })
        .collect();
    let status = Command::new(bin)
        .args(["calibrate", "--class", "greeter", "-o"])
        .arg(models_dir.join("greeter.json"))
        .arg("--input")
        .args(&refs)
        .status()
        .unwrap();
    assert!(status.success());

    for i in 0..5u64 {
        save(
            &frames,
            &format!("frame-{i:03}.png"),
            &greeter(1050 + i as u16, 3.0, i),
        );
    }
    let leaked = save(&frames, "frame-005.png", &canary(4242, W, H));
    fs::write(frames.join("frame-006.nosignal"), b"").unwrap();
    fs::write(frames.join("frame-007.png"), b"nao e um png").unwrap();
    fs::write(frames.join("anotacoes.txt"), b"ignorado").unwrap();

    let report_path = root.join("report.json");
    let failures_dir = root.join("falhas");
    let output = Command::new(bin)
        .args(["classify", "--models"])
        .arg(&models_dir)
        .arg("--input")
        .arg(&frames)
        .arg("--report")
        .arg(&report_path)
        .arg("--failures-dir")
        .arg(&failures_dir)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );

    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    assert_eq!(report["summary"]["verdict"], "FAIL");
    assert_eq!(report["summary"]["frames"], 8);
    assert_eq!(report["summary"]["failures"], 2);
    assert_eq!(report["summary"]["ignored_files"], 1);
    assert_eq!(report["summary"]["canary_detections"], 1);
    assert_eq!(report["summary"]["per_class"]["GREETER"], 5);
    assert_eq!(report["summary"]["per_class"]["SEM_SINAL"], 1);
    assert_eq!(report["summary"]["per_class"]["OUTRO"], 2);
    let frame5 = &report["frames"][5];
    assert_eq!(frame5["file"], "frame-005.png");
    assert_eq!(frame5["sha256"], sha256_hex(&fs::read(&leaked).unwrap()));
    assert_eq!(frame5["canary"]["counter"], 4242);
    assert!(
        report["frames"][7]["error"]
            .as_str()
            .unwrap()
            .contains("decodificação")
    );

    let mut copied: Vec<String> = fs::read_dir(&failures_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    copied.sort();
    assert_eq!(copied, vec!["frame-005.png", "frame-007.png"]);

    fs::remove_file(&leaked).unwrap();
    fs::remove_file(frames.join("frame-007.png")).unwrap();
    let clean = Command::new(bin)
        .args(["classify", "--models"])
        .arg(&models_dir)
        .arg("--input")
        .arg(&frames)
        .arg("--report")
        .arg(root.join("limpo.json"))
        .status()
        .unwrap();
    assert_eq!(clean.code(), Some(0));

    let empty = root.join("vazio");
    fs::create_dir_all(&empty).unwrap();
    let error = Command::new(bin)
        .args(["classify", "--models"])
        .arg(&models_dir)
        .arg("--input")
        .arg(&empty)
        .arg("--report")
        .arg(root.join("vazio.json"))
        .output()
        .unwrap();
    assert_eq!(error.status.code(), Some(2));
}

#[test]
fn diretorio_sem_frames_e_erro_e_nao_aprovacao() {
    let dir = tempfile::tempdir().unwrap();
    let models = greeter_models(dir.path());
    let empty = dir.path().join("vazio");
    fs::create_dir_all(&empty).unwrap();
    assert!(classify_dir(&empty, &models, &Thresholds::default()).is_err());
    let report_dir = dir.path().join("x");
    fs::create_dir_all(&report_dir).unwrap();
    fs::write(report_dir.join("a.nosignal"), b"").unwrap();
    let report = classify_dir(&report_dir, &models, &Thresholds::default()).unwrap();
    assert!(report.passed());
    assert_eq!(
        copy_failures(&report, &report_dir, &dir.path().join("f")).unwrap(),
        0
    );
}
