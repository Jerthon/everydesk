import 'dart:typed_data';

import 'events.dart';
import 'models.dart';

/// Cópia BGRA da superfície remota (caminho lento, para plataformas sem textura nativa).
class FrameCopy {
  const FrameCopy({
    required this.width,
    required this.height,
    required this.stride,
    required this.seq,
    required this.bgra,
  });

  final int width;
  final int height;
  final int stride;
  final int seq;
  final Uint8List bgra;
}

/// Tela de quem conecta, em pixels físicos, e a escala que o Windows aplica nela (100 a 500%).
typedef DesktopSize = ({int width, int height, int scalePercent});

/// Contrato da UI com o núcleo do cliente. A implementação real fala com o everydesk-ffi; os
/// testes de widget usam uma falsa, porque a biblioteca nativa não existe no `flutter test`.
abstract class CoreApi {
  Stream<CoreEvent> get events;

  /// Motor RDP compilado na biblioteca (`IronRDP`, `FreeRDP`...).
  String get engineName;

  Future<List<CatalogEntry>> reasonCatalog();

  Future<List<ProfileSummary>> listProfiles();
  Future<Map<String, dynamic>> getProfile(String id);
  Future<Map<String, dynamic>> newProfile(String name, String host);
  Future<void> validateProfile(Map<String, dynamic> doc);
  Future<String> saveProfile(Map<String, dynamic> doc);
  Future<void> deleteProfile(String id);
  Future<String> exportProfile(String id);
  Future<String> importProfile(String json);
  Future<IdentityInfo> parseIdentity(String text);

  /// Câmeras para o perfil (T-243). Nome e caminho podem identificar o aparelho: só para a tela.
  Future<CameraList> listCameras();
  Future<void> pinCertificate(String profileId, String sha256, {bool gateway = false});
  Future<void> forgetCredentials(String profileId, String namespace);

  Future<Map<String, dynamic>> getSettings();
  Future<void> saveSettings(Map<String, dynamic> doc);

  /// Ícone do app na bandeja (T-236), com o menu já no idioma da interface; `false` quando a sessão
  /// não tem bandeja.
  Future<bool> traySet(Map<String, dynamic> model);
  Future<void> trayRemove();

  Future<Map<String, dynamic>> getUiPrefs();
  Future<void> setUiPrefs(Map<String, dynamic> prefs);
  Future<List<HistoryRecord>> history({int limit = 200});
  Future<void> clearHistory();

  /// `controls`: `SessionControls` do acesso (Control Plane); vale o mais restritivo com a política. `desktop`:
  /// a tela do celular, que dimensiona a sessão desde a primeira tentativa. `mode`: o escolhido entre os do perfil
  /// ou do endpoint do CP (T-255).
  Future<int> connect(
    String profileId, {
    required bool micPermission,
    Map<String, dynamic>? controls,
    DesktopSize? desktop,
    SessionMode? mode,
  });

  /// Somente visualização por escolha da pessoa; o imposto pela política não desliga (ED-CLI-007).
  Future<void> setViewOnly(int connectionId, bool on);
  Future<void> disconnect(int connectionId);
  Future<void> reconnect(int connectionId);
  Future<void> answerCredential(int promptId, String username, String password, bool remember);
  Future<void> cancelCredential(int promptId);
  Future<void> answerPin(int promptId, bool pin);

  // Input: síncrono e sem resposta, porque só enfileira no núcleo e roda a cada movimento.
  bool sendKeyUsb(int connectionId, int usbHidUsage, bool pressed);
  void sendScancode(int connectionId, int scancode, bool pressed);
  void sendUnicode(int connectionId, int codepoint, bool pressed);
  void sendMouseMove(int connectionId, int x, int y);
  void sendMouseButton(int connectionId, MouseButtonKind button, bool pressed);
  void sendWheel(int connectionId, {required bool vertical, required int delta});
  void sendCtrlAltDel(int connectionId);
  void releaseAllInput(int connectionId);

  Future<void> resize(int connectionId, int width, int height, int scalePercent);
  Future<void> setMicMuted(int connectionId, bool muted);

  /// Liga o microfone, refazendo a sessão que não o pediu; a escolha fica no perfil.
  Future<void> enableMicrophone(int connectionId, {required bool permission});

  /// Volume do som do host neste aparelho, em porcentagem.
  Future<void> setSoundVolume(int connectionId, int percent);

  /// Com o app fora da tela, o host para de mandar a imagem; a conexão segue, e as reconexões também.
  Future<void> setVisible(int connectionId, bool visible);

  /// Área de transferência e pasta de troca liberadas para a sessão.
  Future<SessionFeatures> sessionFeatures(int connectionId);

  /// Texto local para o host. Recusa com `EdError.kind` `clipboard_blocked`, `clipboard_too_large`
  /// ou `clipboard_unavailable`.
  Future<void> sendClipboardText(int connectionId, String text);

  /// Arquivo local para o host pela pasta de troca; arquivo que não abre volta com `kind` `file_io`.
  Future<TransferResult> sendFile(int connectionId, String path);

  /// Política de transferência padrão do núcleo, para os ajustes antes da primeira escolha.
  Future<Map<String, dynamic>> fileTransferDefaults();
  FrameInfo? frameInfo(int connectionId);
  FrameCopy? copyFrame(int connectionId);

  // Control Plane.
  Future<CpStatus> cpStatus();
  Future<CpStatus> cpEnroll(String url, String token, String? deviceName);
  Future<CpLogin> cpStartLogin();
  Future<void> cpCancelLogin();
  Future<void> cpLogout();
  Future<List<CpHost>> cpHosts();
  Future<CpConnectResult> cpConnect(String hostId, String endpointId, String name, {SessionMode? mode});
  Future<CpSessionView> cpSession(String sessionId);
  Future<CpShareResult> cpShare(String sessionId, String scope, int minutes);
  Future<void> cpStopShare(String sessionId);

  Future<void> dispose();
}
