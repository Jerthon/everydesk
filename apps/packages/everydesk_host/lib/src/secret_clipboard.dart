import 'dart:async';

import 'package:flutter/services.dart';

/// Senha copiada pelas telas do host. A sincronização da área de transferência de uma sessão aberta no
/// app não a envia ao computador remoto, e ela sai da área de transferência depois de [clearAfter], se
/// ainda estiver lá, para não ficar no histórico do sistema.
abstract final class SecretClipboard {
  static const clearAfter = Duration(seconds: 90);
  static String? _secret;
  static Timer? _clear;

  static Future<void> copy(String secret) async {
    _secret = secret;
    _clear?.cancel();
    _clear = Timer(clearAfter, () => unawaited(_clearIfStill(secret)));
    await Clipboard.setData(ClipboardData(text: secret));
  }

  static bool isSecret(String text) => text == _secret;

  static Future<void> _clearIfStill(String secret) async {
    try {
      if ((await Clipboard.getData(Clipboard.kTextPlain))?.text == secret) {
        await Clipboard.setData(const ClipboardData(text: ''));
      }
    } on PlatformException {
      // Sem acesso à área de transferência (no Wayland, sem foco): a senha fica até a próxima cópia.
    }
  }
}
