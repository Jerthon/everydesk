#ifndef RUNNER_EVERYDESK_PLUGIN_H_
#define RUNNER_EVERYDESK_PLUGIN_H_

#include <flutter/flutter_engine.h>
#include <flutter/method_channel.h>
#include <windows.h>

#include <map>
#include <memory>
#include <optional>

struct EverydeskTexture;

// Canal "everydesk/native" no Windows: textura de pixels (T-112), tela cheia e captura de
// atalhos por hook de teclado de baixo nível enquanto a janela tem foco.
class EverydeskPlugin {
 public:
  EverydeskPlugin(flutter::FlutterEngine* engine, HWND window);
  ~EverydeskPlugin();

  EverydeskPlugin(const EverydeskPlugin&) = delete;
  EverydeskPlugin& operator=(const EverydeskPlugin&) = delete;

  // Perda de foco solta a captura; chamado pelo laço de mensagens da janela.
  std::optional<LRESULT> HandleMessage(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam);

 private:
  void HandleCall(const flutter::MethodCall<flutter::EncodableValue>& call,
                  std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  bool SetFullscreen(bool on);
  bool SetGrab(bool on);

  FlutterDesktopTextureRegistrarRef textures_;
  HWND window_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
  std::map<int64_t, std::unique_ptr<EverydeskTexture>> registered_;
  bool fullscreen_ = false;
  WINDOWPLACEMENT placement_{sizeof(WINDOWPLACEMENT)};
  LONG_PTR style_ = 0;
};

#endif  // RUNNER_EVERYDESK_PLUGIN_H_
