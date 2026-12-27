import 'dart:async';
import 'dart:io';
import 'dart:ui' show AppExitType;

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'events.dart';

/// Textos da notificação de sessão aberta, no idioma do app e sem dizer a que computador ele está conectado:
/// ela pode aparecer na tela de bloqueio.
/// `microphone`: a sessão leva o microfone, e o Android só o deixa aberto fora da tela se o serviço disser isso.
typedef SessionNotice = ({String title, String text, String disconnect, bool microphone});

/// Recursos do runner nativo: textura de quadros (T-112), tela cheia e captura de atalhos do
/// sistema. Plataforma sem o runner (testes, Android por enquanto) cai no caminho lento.
class PlatformBridge {
  const PlatformBridge();

  static const _channel = MethodChannel('everydesk/native');

  Future<T?> _invoke<T>(String method, [Object? args]) async {
    try {
      return await _channel.invokeMethod<T>(method, args);
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Id da textura do Flutter para a conexão, ou `null` sem suporte nativo.
  Future<int?> registerTexture(int connectionId) => _invoke<int>('textureRegister', connectionId);

  Future<void> frameAvailable(int textureId) => _invoke<void>('textureFrameAvailable', textureId);

  Future<void> unregisterTexture(int textureId) => _invoke<void>('textureUnregister', textureId);

  /// Tempos de conversão/entrega de quadro medidos no runner (ADR-006), em microssegundos.
  Future<Map<Object?, Object?>?> textureStats(int textureId) =>
      _invoke<Map<Object?, Object?>>('textureStats', textureId);

  Future<bool> setFullscreen(bool on) async => await _invoke<bool>('setFullscreen', on) ?? false;

  /// Tela do celular acesa enquanto a sessão está aberta.
  Future<void> keepScreenOn(bool on) => _invoke<void>('keepScreenOn', on);

  /// No Android, o app fora da tela é congelado em segundos e o sistema fecha as conexões dele. Com sessão
  /// aberta, um serviço o mantém de pé, com a notificação que o Android exige; `null` o encerra. No iOS não há
  /// equivalente.
  Future<void> keepConnected(SessionNotice? notice) => _invoke<void>(
    'keepConnected',
    notice == null
        ? null
        : {
            'title': notice.title,
            'text': notice.text,
            'disconnect': notice.disconnect,
            'microphone': notice.microphone,
          },
  );

  /// Permissão do microfone, pedida à pessoa se ainda faltar. No desktop não há o que pedir.
  Future<bool> requestMicrophone() async => await _invoke<bool>('requestMicrophone') ?? true;

  /// Foco do áudio do Android enquanto o som do host sai aqui: os outros aplicativos baixam o deles, e numa
  /// ligação é este que cala. O volume a usar chega por `listen`.
  Future<void> holdAudioFocus(bool on) => _invoke<void>('holdAudioFocus', on);

  /// Pedidos do sistema: desconectar, pela notificação de `keepConnected`, e o volume, pelo foco do áudio.
  void listen({required VoidCallback onDisconnect, required ValueChanged<int> onSoundVolume}) =>
      _channel.setMethodCallHandler((call) async {
        switch (call.method) {
          case 'disconnect':
            onDisconnect();
          case 'soundVolume':
            onSoundVolume(call.arguments as int);
        }
      });

  /// Janela do app pela bandeja (T-236): fechar só a esconde, e o ícone a traz de volta.
  Future<void> showWindow() => _invoke<void>('windowShow');

  Future<void> hideWindow() => _invoke<void>('windowHide');

  /// Fecha o app de vez, sem passar pelo fechar-para-a-bandeja.
  Future<void> exitApp() async {
    await ServicesBinding.instance.exitApplication(AppExitType.required);
  }

  /// Com a janela em foco, faz Super e Alt+Tab irem para o host remoto (keyboard-shortcuts-inhibit
  /// no Wayland, grab no X11, hook de baixo nível no Windows).
  Future<bool> grabKeyboard(bool on) async => await _invoke<bool>('grabKeyboard', on) ?? false;

  /// Texto da área de transferência do sistema; `null` quando vazia, sem texto ou inacessível.
  Future<String?> readClipboardText() async {
    try {
      return (await Clipboard.getData(Clipboard.kTextPlain))?.text;
    } on PlatformException {
      return null;
    }
  }

  Future<void> writeClipboardText(String text) async {
    try {
      await Clipboard.setData(ClipboardData(text: text));
    } on PlatformException {
      // Sessão gráfica sem área de transferência: o texto do host só não chega aqui.
    }
  }

  /// Abre a pasta no gerenciador de arquivos do sistema.
  Future<bool> openFolder(String path) async {
    if (!Platform.isLinux) {
      return false;
    }
    try {
      final result = await Process.run('xdg-open', [path]);
      return result.exitCode == 0;
    } on ProcessException {
      return false;
    }
  }
}

/// Formas do cursor do host como cursores do sistema: pelo runner no Linux e pelos cursores
/// personalizados do engine no Windows. Nas outras plataformas fica a seta padrão.
class HostCursors {
  static const _native = MethodChannel('everydesk/native');

  /// O Windows monta a máscara do cursor pixel a pixel: as formas já criadas ficam guardadas.
  static const capacity = 32;

  /// Da menos para a mais usada.
  final _ready = <String>{};
  final _pending = <String, Future<bool>>{};

  /// Cursor do sistema para o pedido do host; sem pedido ou sem suporte, a seta padrão.
  Future<MouseCursor> resolve(HostCursorEvent? event) async {
    if (event == null) {
      return SystemMouseCursors.basic;
    }
    if (event.hidden) {
      return SystemMouseCursors.none;
    }
    final image = event.image;
    if (image == null || !await _create(image)) {
      return SystemMouseCursors.basic;
    }
    return HostMouseCursor._(image.key, this);
  }

  Future<bool> _create(HostCursorImage image) {
    final key = image.key;
    if (_ready.remove(key)) {
      _ready.add(key);
      return Future.value(true);
    }
    return _pending[key] ??= _createOnPlatform(image).then((ok) {
      _pending.remove(key);
      if (ok) {
        _ready.add(key);
        while (_ready.length > capacity) {
          final oldest = _ready.first;
          _ready.remove(oldest);
          unawaited(_call('cursorDelete', 'deleteCustomCursor/windows', oldest));
        }
      }
      return ok;
    });
  }

  Future<bool> _createOnPlatform(HostCursorImage image) async {
    // O engine do Windows copia `width * height * 4` bytes sem conferir.
    if (image.bgra.length != image.width * image.height * 4) {
      return false;
    }
    try {
      switch (defaultTargetPlatform) {
        case TargetPlatform.linux:
          return await _native.invokeMethod<bool>('cursorCreate', {
                'key': image.key,
                'width': image.width,
                'height': image.height,
                'hotX': image.hotX,
                'hotY': image.hotY,
                'bgra': image.bgra,
              }) ??
              false;
        case TargetPlatform.windows:
          await SystemChannels.mouseCursor.invokeMethod<String>('createCustomCursor/windows', {
            'name': image.key,
            'buffer': image.bgra,
            'width': image.width,
            'height': image.height,
            'hotX': image.hotX.toDouble(),
            'hotY': image.hotY.toDouble(),
          });
          return true;
        default:
          return false;
      }
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  Future<void> _activate(String key) => _call('cursorActivate', 'setCustomCursor/windows', key);

  Future<void> _call(String linux, String windows, String key) async {
    try {
      switch (defaultTargetPlatform) {
        case TargetPlatform.linux:
          await _native.invokeMethod<Object?>(linux, key);
        case TargetPlatform.windows:
          await SystemChannels.mouseCursor.invokeMethod<Object?>(windows, {'name': key});
        default:
      }
    } on MissingPluginException {
      // Sem o runner, o cursor só não muda.
    } on PlatformException {
      // Forma descartada por outra sessão: fica o cursor anterior até a próxima troca.
    }
  }
}

/// Cursor do host já criado no sistema. Igual pela chave, para o Flutter não reativar a mesma forma.
class HostMouseCursor extends MouseCursor {
  const HostMouseCursor._(this.key, this._registry);

  final String key;
  final HostCursors _registry;

  @override
  MouseCursorSession createSession(int device) => _HostCursorSession(this, device);

  @override
  String get debugDescription => 'HostMouseCursor($key)';

  @override
  bool operator ==(Object other) => other is HostMouseCursor && other.key == key;

  @override
  int get hashCode => key.hashCode;
}

class _HostCursorSession extends MouseCursorSession {
  _HostCursorSession(HostMouseCursor super.cursor, super.device);

  @override
  Future<void> activate() {
    final host = cursor as HostMouseCursor;
    return host._registry._activate(host.key);
  }

  @override
  void dispose() {}
}
