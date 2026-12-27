//! Gera os bindings contra os headers do FreeRDP do sistema (pkg-config). Só passam as séries
//! validadas com o motor, porque ele depende do layout das structs públicas e de callbacks de cada
//! série; o binário roda só com a série dos headers do build (`FREERDP_SERIES`).

use std::env;
use std::path::PathBuf;

const LIBS: [&str; 3] = ["freerdp3", "freerdp-client3", "winpr3"];
/// 3.33 e 3.34: o Fedora 44 trocou a 3.33.1 pela 3.34.1 nas atualizações de 08/12/2026.
const SERIES: std::ops::Range<&str> = "3.33".."3.35";

const FUNCTIONS: &[&str] = &[
    "freerdp_client_context_(new|free)",
    "freerdp_(connect|disconnect|abort_connect_context|shall_disconnect_context)",
    "freerdp_(get_event_handles|check_event_handles)",
    "freerdp_(get_last_error|get_last_error_name|set_last_error_ex|error_info)",
    "freerdp_(get_version_string|get_build_revision|get_build_config|get_transport_sent)",
    "freerdp_settings_(get|set)_(bool|uint16|uint32|int32|uint64|string|pointer)",
    "freerdp_settings_(get_string_writable|set_pointer_len|set_monitor_def_array_sorted)",
    "freerdp_client_add_(static_channel|dynamic_channel|device_channel)",
    "freerdp_client_On(Channel(Connected|Disconnected))EventHandler",
    "freerdp_input_send_.*",
    "freerdp_register_addin_provider",
    "freerdp_channels_load_static_addin_entry",
    "freerdp_(get|set)_io_callbacks",
    "transport_get_context",
    "freerdp_channels_get_id_by_name",
    "gdi_(init|free|resize)",
    "graphics_register_pointer",
    "freerdp_image_copy_from_pointer_data",
    "h264_context_(new|free)",
    "PubSub_(Subscribe|Unsubscribe)",
    "CreateEventA|SetEvent|ResetEvent|CloseHandle|WaitForMultipleObjects",
    "WLog_(GetRoot|SetLogLevel)",
];

const TYPES: &[&str] = &[
    "rdpClientContext",
    "RDP_CLIENT_ENTRY_POINTS",
    "Channel(Connected|Disconnected)EventArgs",
    "DispClientContext",
    "DISPLAY_CONTROL_MONITOR_LAYOUT",
    "CliprdrClientContext",
    "CLIPRDR_.*",
    "RdpgfxClientContext",
    "RDPGFX_AVC4(20|44)_BITMAP_STREAM",
    "RDPGFX_CODECID",
    "rdpGdi",
    "rdpGraphics",
    "rdpPointer",
    "gdiBitmap",
    "GDI_(DC|WND|RGN)",
    "rdpUpdate",
    "rdpMonitor",
    "rdpAutoDetect",
    "IAudinDevice",
    "AUDIO_FORMAT",
    "FREERDP_AUDIN_DEVICE_ENTRY_POINTS",
    "PFREERDP_AUDIN_DEVICE_ENTRY",
    "PVIRTUALCHANNELENTRY",
    // Plugin de canal dinâmico próprio (câmera, T-243).
    "IDRDYNVC_ENTRY_POINTS",
    "IWTS.*",
    "wStream",
    "rdp_auth_reason",
    "rdpTransportIo",
    // Os VERIFY_CERT_FLAG_* viraram este enum na 3.34; na 3.33 são macros e vêm pelo VARS.
    "RDP_VERIFY_CERT_FLAG",
];

const VARS: &[&str] = &[
    "FreeRDP_.*",
    "FREERDP_ERROR_.*",
    "ERRCONNECT_.*",
    "ERRINFO_.*",
    "PIXEL_FORMAT_(BGRA32|BGRX32)",
    "PTR_FLAGS_.*",
    "PTR_XFLAGS_.*",
    "KBD_FLAGS_.*",
    "VERIFY_CERT_FLAG_.*",
    "CF_UNICODETEXT",
    "CB_.*",
    "DISPLAY_CONTROL_.*",
    "ORIENTATION_.*",
    "CHANNEL_RC_.*",
    "WAIT_(OBJECT_0|TIMEOUT|FAILED)",
    "WLOG_(OFF|ERROR|WARN|FATAL)",
    "TRANSPORT_TYPE_UDP_.*",
    "PERF_.*",
    "CONNECTION_TYPE_.*",
    "OSMAJORTYPE_.*",
    "OSMINORTYPE_.*",
    "RDP_CLIENT_INTERFACE_VERSION",
    "MAXIMUM_WAIT_OBJECTS",
    "WheelRotationMask",
    "FREERDP_ADDIN_.*",
    "AUTH_.*",
    "GATEWAY_MESSAGE_.*",
    "TSC_PROXY_MODE_.*",
    "CLIPRDR_FLAG_.*",
    "CB_(MONITOR_READY|FORMAT_LIST|FORMAT_LIST_RESPONSE|FORMAT_DATA_REQUEST|FORMAT_DATA_RESPONSE|CLIP_CAPS)",
    "DISP_DVC_CHANNEL_NAME|RDPGFX_DVC_CHANNEL_NAME|AUDIN_DVC_CHANNEL_NAME|CLIPRDR_SVC_CHANNEL_NAME|RDPSND_CHANNEL_NAME",
];

fn main() {
    let mut include_paths = Vec::new();
    let mut series = String::new();
    for lib in LIBS {
        let found = pkg_config::Config::new()
            .range_version(SERIES)
            .probe(lib)
            .unwrap_or_else(|e| {
                panic!("{lib} 3.33.x ou 3.34.x não encontrado via pkg-config (instale freerdp-devel): {e}")
            });
        if series.is_empty() {
            series = found
                .version
                .split('.')
                .take(2)
                .collect::<Vec<_>>()
                .join(".");
        }
        include_paths.extend(found.include_paths);
    }
    include_paths.sort();
    include_paths.dedup();
    println!("cargo:rustc-env=FREERDP_SERIES={series}");

    println!("cargo:rerun-if-changed=wrapper.h");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap_or_else(|_| ".".to_owned()));
    let mut builder = bindgen::Builder::default()
        .header("wrapper.h")
        .clang_args(
            include_paths
                .iter()
                .map(|path| format!("-I{}", path.display())),
        )
        .rust_edition(bindgen::RustEdition::Edition2024)
        .default_enum_style(bindgen::EnumVariation::Consts)
        .prepend_enum_name(false)
        // Constantes como FREERDP_ERROR_* e PIXEL_FORMAT_* são macros com argumentos. O fallback grava
        // um .pch ao lado do wrapper.h por padrão; com os fontes só para leitura, essas constantes
        // sumiam sem erro.
        .clang_macro_fallback()
        .clang_macro_fallback_build_dir(&out)
        .derive_default(true)
        .generate_comments(false)
        .layout_tests(false)
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()));
    for pattern in FUNCTIONS {
        builder = builder.allowlist_function(pattern);
    }
    for pattern in TYPES {
        builder = builder.allowlist_type(pattern);
    }
    for pattern in VARS {
        builder = builder.allowlist_var(pattern);
    }

    let bindings = builder
        .generate()
        .unwrap_or_else(|e| panic!("bindgen falhou nos headers do FreeRDP: {e}"));
    bindings
        .write_to_file(out.join("bindings.rs"))
        .unwrap_or_else(|e| panic!("não foi possível gravar os bindings: {e}"));
}
