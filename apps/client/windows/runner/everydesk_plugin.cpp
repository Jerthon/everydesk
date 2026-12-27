#include "everydesk_plugin.h"

#include <everydesk_ffi.h>
#include <flutter/standard_method_codec.h>
#include <flutter_plugin_registrar.h>
#include <flutter_texture_registrar.h>

#include <algorithm>
#include <chrono>
#include <mutex>
#include <vector>

// Estado de uma textura: o engine chama `Copy` na thread de rasterização e devolve o buffer pelo
// `release_callback` quando termina o upload; só então o Rust pode reescrevê-lo.
struct EverydeskTexture {
  uint64_t connection_id = 0;
  int64_t id = -1;
  FlutterDesktopPixelBuffer buffer{};
  std::mutex stats_lock;
  std::vector<int64_t> samples_us;
};

namespace {

const uint8_t kBlackPixel[4] = {0, 0, 0, 255};
constexpr size_t kMaxSamples = 600;

HHOOK g_hook = nullptr;
HWND g_hook_window = nullptr;

void ReleaseBuffer(void* context) {
  ed_texture_release(static_cast<EverydeskTexture*>(context)->connection_id);
}

const FlutterDesktopPixelBuffer* CopyPixels(size_t width, size_t height, void* user_data) {
  (void)width;
  (void)height;
  auto* texture = static_cast<EverydeskTexture*>(user_data);
  const auto start = std::chrono::steady_clock::now();
  EdPixelBuffer frame{};
  texture->buffer.release_callback = ReleaseBuffer;
  texture->buffer.release_context = texture;
  if (ed_texture_acquire(texture->connection_id, &frame) == 0 || frame.data == nullptr) {
    texture->buffer.buffer = kBlackPixel;
    texture->buffer.width = 1;
    texture->buffer.height = 1;
    return &texture->buffer;
  }
  const int64_t elapsed =
      std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start).count();
  {
    std::lock_guard<std::mutex> guard(texture->stats_lock);
    texture->samples_us.push_back(elapsed);
    if (texture->samples_us.size() > kMaxSamples) {
      texture->samples_us.erase(texture->samples_us.begin());
    }
  }
  texture->buffer.buffer = frame.data;
  texture->buffer.width = frame.width;
  texture->buffer.height = frame.height;
  return &texture->buffer;
}

// Teclas que o Windows consumiria antes do app (menu Iniciar, Alt+Tab, Ctrl+Esc) vão para a
// janela em foco como mensagens comuns, e o Flutter as entrega ao host remoto.
LRESULT CALLBACK KeyboardHook(int code, WPARAM wparam, LPARAM lparam) {
  if (code == HC_ACTION && g_hook_window != nullptr && GetForegroundWindow() == g_hook_window) {
    const auto* info = reinterpret_cast<KBDLLHOOKSTRUCT*>(lparam);
    const bool alt = (info->flags & LLKHF_ALTDOWN) != 0;
    const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
    const bool system = info->vkCode == VK_LWIN || info->vkCode == VK_RWIN || info->vkCode == VK_APPS ||
                        (alt && (info->vkCode == VK_TAB || info->vkCode == VK_ESCAPE || info->vkCode == VK_F4)) ||
                        (ctrl && info->vkCode == VK_ESCAPE);
    HWND focus = GetFocus();
    if (system && focus != nullptr) {
      const bool up = (info->flags & LLKHF_UP) != 0;
      LPARAM key_lparam = 1 | (static_cast<LPARAM>(info->scanCode & 0xFF) << 16);
      if (info->flags & LLKHF_EXTENDED) {
        key_lparam |= static_cast<LPARAM>(1) << 24;
      }
      if (alt) {
        key_lparam |= static_cast<LPARAM>(1) << 29;
      }
      if (up) {
        key_lparam |= (static_cast<LPARAM>(1) << 30) | (static_cast<LPARAM>(1) << 31);
      }
      const UINT message = alt ? (up ? WM_SYSKEYUP : WM_SYSKEYDOWN) : (up ? WM_KEYUP : WM_KEYDOWN);
      PostMessage(focus, message, info->vkCode, key_lparam);
      return 1;
    }
  }
  return CallNextHookEx(g_hook, code, wparam, lparam);
}

}  // namespace

EverydeskPlugin::EverydeskPlugin(flutter::FlutterEngine* engine, HWND window)
    : textures_(FlutterDesktopRegistrarGetTextureRegistrar(engine->GetRegistrarForPlugin("EverydeskPlugin"))),
      window_(window) {
  channel_ = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
      engine->messenger(), "everydesk/native", &flutter::StandardMethodCodec::GetInstance());
  channel_->SetMethodCallHandler([this](const auto& call, auto result) { HandleCall(call, std::move(result)); });
}

EverydeskPlugin::~EverydeskPlugin() {
  SetGrab(false);
  for (auto& entry : registered_) {
    FlutterDesktopTextureRegistrarUnregisterExternalTexture(textures_, entry.first, nullptr, nullptr);
    ed_texture_close(entry.second->connection_id);
  }
}

std::optional<LRESULT> EverydeskPlugin::HandleMessage(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam) {
  (void)hwnd;
  (void)wparam;
  (void)lparam;
  if (message == WM_KILLFOCUS || (message == WM_ACTIVATE && LOWORD(wparam) == WA_INACTIVE)) {
    SetGrab(false);
  }
  return std::nullopt;
}

bool EverydeskPlugin::SetFullscreen(bool on) {
  if (on == fullscreen_) {
    return true;
  }
  if (on) {
    style_ = GetWindowLongPtr(window_, GWL_STYLE);
    GetWindowPlacement(window_, &placement_);
    MONITORINFO monitor{sizeof(MONITORINFO)};
    GetMonitorInfo(MonitorFromWindow(window_, MONITOR_DEFAULTTONEAREST), &monitor);
    SetWindowLongPtr(window_, GWL_STYLE, style_ & ~WS_OVERLAPPEDWINDOW);
    SetWindowPos(window_, HWND_TOP, monitor.rcMonitor.left, monitor.rcMonitor.top,
                 monitor.rcMonitor.right - monitor.rcMonitor.left, monitor.rcMonitor.bottom - monitor.rcMonitor.top,
                 SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
  } else {
    SetWindowLongPtr(window_, GWL_STYLE, style_);
    SetWindowPlacement(window_, &placement_);
    SetWindowPos(window_, nullptr, 0, 0, 0, 0,
                 SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
  }
  fullscreen_ = on;
  return true;
}

bool EverydeskPlugin::SetGrab(bool on) {
  if (!on) {
    if (g_hook != nullptr) {
      UnhookWindowsHookEx(g_hook);
      g_hook = nullptr;
      g_hook_window = nullptr;
    }
    return true;
  }
  if (g_hook == nullptr) {
    g_hook_window = window_;
    g_hook = SetWindowsHookEx(WH_KEYBOARD_LL, KeyboardHook, GetModuleHandle(nullptr), 0);
  }
  return g_hook != nullptr;
}

void EverydeskPlugin::HandleCall(const flutter::MethodCall<flutter::EncodableValue>& call,
                                 std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const auto& name = call.method_name();
  const auto* args = call.arguments();
  const auto as_int = [args](int64_t* out) {
    if (const auto* v32 = std::get_if<int32_t>(args)) {
      *out = *v32;
      return true;
    }
    if (const auto* v64 = std::get_if<int64_t>(args)) {
      *out = *v64;
      return true;
    }
    return false;
  };
  int64_t value = 0;
  if (name == "textureRegister" && as_int(&value)) {
    if (ed_texture_open(static_cast<uint64_t>(value)) == 0) {
      result->Error("not_initialized", "núcleo não inicializado");
      return;
    }
    auto texture = std::make_unique<EverydeskTexture>();
    texture->connection_id = static_cast<uint64_t>(value);
    FlutterDesktopTextureInfo info{};
    info.type = kFlutterDesktopPixelBufferTexture;
    info.pixel_buffer_config.callback = CopyPixels;
    info.pixel_buffer_config.user_data = texture.get();
    texture->id = FlutterDesktopTextureRegistrarRegisterExternalTexture(textures_, &info);
    const int64_t id = texture->id;
    registered_[id] = std::move(texture);
    result->Success(flutter::EncodableValue(id));
    return;
  }
  if (name == "textureFrameAvailable" && as_int(&value)) {
    if (registered_.count(value) != 0) {
      FlutterDesktopTextureRegistrarMarkExternalTextureFrameAvailable(textures_, value);
    }
    result->Success();
    return;
  }
  if (name == "textureUnregister" && as_int(&value)) {
    auto it = registered_.find(value);
    if (it != registered_.end()) {
      // O fechamento dos buffers espera o engine confirmar que não usa mais a textura.
      auto* texture = it->second.release();
      registered_.erase(it);
      FlutterDesktopTextureRegistrarUnregisterExternalTexture(
          textures_, value,
          [](void* data) {
            auto* t = static_cast<EverydeskTexture*>(data);
            ed_texture_close(t->connection_id);
            delete t;
          },
          texture);
    }
    result->Success();
    return;
  }
  if (name == "textureStats" && as_int(&value)) {
    auto it = registered_.find(value);
    if (it == registered_.end()) {
      result->Success();
      return;
    }
    std::vector<int64_t> samples;
    {
      std::lock_guard<std::mutex> guard(it->second->stats_lock);
      samples = it->second->samples_us;
    }
    flutter::EncodableMap stats;
    stats[flutter::EncodableValue("count")] = flutter::EncodableValue(static_cast<int64_t>(samples.size()));
    if (!samples.empty()) {
      std::sort(samples.begin(), samples.end());
      const auto at = [&samples](double q) {
        return samples[std::min(samples.size() - 1, static_cast<size_t>(q * samples.size()))];
      };
      stats[flutter::EncodableValue("p50_us")] = flutter::EncodableValue(at(0.50));
      stats[flutter::EncodableValue("p95_us")] = flutter::EncodableValue(at(0.95));
      stats[flutter::EncodableValue("max_us")] = flutter::EncodableValue(samples.back());
    }
    result->Success(flutter::EncodableValue(stats));
    return;
  }
  if (name == "setFullscreen") {
    if (const auto* on = std::get_if<bool>(args)) {
      result->Success(flutter::EncodableValue(SetFullscreen(*on)));
      return;
    }
  }
  if (name == "grabKeyboard") {
    if (const auto* on = std::get_if<bool>(args)) {
      result->Success(flutter::EncodableValue(SetGrab(*on)));
      return;
    }
  }
  result->NotImplemented();
}
