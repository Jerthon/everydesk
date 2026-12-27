import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'core_api.dart';
import 'events.dart';
import 'models.dart';

/// Mesma constante de `capi.rs`; biblioteca de outra versão é recusada em vez de corromper memória.
const int kAbiVersion = 1;

typedef _CallC = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _PollC = Pointer<Utf8> Function(Uint32, Uint32);
typedef _PollDart = Pointer<Utf8> Function(int, int);
typedef _FreeC = Void Function(Pointer<Utf8>);
typedef _FreeDart = void Function(Pointer<Utf8>);
typedef _AbiC = Uint32 Function();
typedef _AbiDart = int Function();
typedef _FrameCopyC = Int32 Function(Uint64, Pointer<Uint8>, Size, Pointer<EdFrameInfo>);
typedef _FrameCopyDart = int Function(int, Pointer<Uint8>, int, Pointer<EdFrameInfo>);

final class EdFrameInfo extends Struct {
  @Uint32()
  external int width;
  @Uint32()
  external int height;
  @Uint32()
  external int stride;
  @Uint64()
  external int seq;
}

/// Ligação crua com a libeverydesk_ffi; cada isolate abre a sua (o SO devolve a mesma cópia).
class NativeLibrary {
  NativeLibrary._(DynamicLibrary lib)
    : _call = lib.lookupFunction<_CallC, _CallC>('ed_call'),
      _poll = lib.lookupFunction<_PollC, _PollDart>('ed_poll_events'),
      _free = lib.lookupFunction<_FreeC, _FreeDart>('ed_string_free'),
      _abi = lib.lookupFunction<_AbiC, _AbiDart>('ed_abi_version'),
      _frameCopy = lib.lookupFunction<_FrameCopyC, _FrameCopyDart>('ed_frame_copy');

  final _CallC _call;
  final _PollDart _poll;
  final _FreeDart _free;
  final _AbiDart _abi;
  final _FrameCopyDart _frameCopy;

  static String defaultPath() {
    final override = Platform.environment['EVERYDESK_FFI_LIB'];
    if (override != null && override.isNotEmpty) {
      return override;
    }
    final dir = File(Platform.resolvedExecutable).parent.path;
    if (Platform.isWindows) {
      return '$dir\\everydesk_ffi.dll';
    }
    if (Platform.isAndroid) {
      return 'libeverydesk_ffi.so';
    }
    // O runner Linux instala a biblioteca em lib/ ao lado do executável.
    return '$dir/lib/libeverydesk_ffi.so';
  }

  static NativeLibrary open(String path) {
    // No iOS a biblioteca é estática e vem ligada ao próprio executável do app.
    final library = NativeLibrary._(Platform.isIOS ? DynamicLibrary.process() : DynamicLibrary.open(path));
    final version = library._abi();
    if (version != kAbiVersion) {
      throw EdError('Biblioteca do núcleo incompatível (ABI $version, esperado $kAbiVersion).');
    }
    return library;
  }

  String roundTrip(String request) {
    final units = utf8.encode(request);
    final input = malloc<Uint8>(units.length + 1);
    final view = input.asTypedList(units.length + 1)
      ..setAll(0, units)
      ..[units.length] = 0;
    try {
      final output = _call(input.cast());
      try {
        return output.toDartString();
      } finally {
        _free(output);
      }
    } finally {
      // Respostas a pedidos de credencial passam por este buffer; zera antes de devolver.
      view.fillRange(0, view.length, 0);
      malloc.free(input);
    }
  }

  String poll(int max, int timeoutMs) {
    final output = _poll(max, timeoutMs);
    try {
      return output.toDartString();
    } finally {
      _free(output);
    }
  }

  Object? call(String method, [Map<String, Object?> args = const {}]) =>
      decodeResponse(roundTrip(jsonEncode({'method': method, 'args': args})));
}

Object? decodeResponse(String text) {
  final response = jsonDecode(text) as Map<String, dynamic>;
  final error = response['error'];
  if (error is Map<String, dynamic>) {
    throw EdError.fromJson(error);
  }
  return response['ok'];
}

/// Implementação real: comandos que podem tocar disco ou cofre vão para um isolate de trabalho;
/// input vai direto, porque só enfileira; eventos chegam de outro isolate em espera bloqueante.
class NativeCoreApi implements CoreApi {
  NativeCoreApi._(this._lib, this._path, this.engineName);

  final NativeLibrary _lib;
  final String _path;
  @override
  final String engineName;

  final _events = StreamController<CoreEvent>.broadcast();
  final _pending = <int, Completer<String>>{};
  final _responses = ReceivePort('everydesk-respostas');
  final _eventPort = ReceivePort('everydesk-eventos');
  SendPort? _eventAcks;
  SendPort? _commands;
  // Chamadas ao Control Plane esperam a rede (até 20 s); isolate próprio para não travar o resto.
  SendPort? _cpCommands;
  Isolate? _commandIsolate;
  Isolate? _cpIsolate;
  Isolate? _eventIsolate;
  int _nextRequest = 1;
  Pointer<Uint8> _frameBuffer = nullptr;
  int _frameBufferLen = 0;

  static Future<NativeCoreApi> open({String? path, String? configDir}) async {
    final resolved = path ?? NativeLibrary.defaultPath();
    final lib = NativeLibrary.open(resolved);
    lib.call('init', {'config_dir': configDir});
    final engine = lib.call('engine_name') as String? ?? '';
    final api = NativeCoreApi._(lib, resolved, engine);
    await api._start();
    return api;
  }

  Future<void> _start() async {
    final ready = <Completer<SendPort>>[];
    _responses.listen((message) {
      if (message is SendPort) {
        ready.removeAt(0).complete(message);
      } else if (message is List && message.length == 2) {
        _pending.remove(message[0] as int)?.complete(message[1] as String);
      }
    });
    Future<SendPort> spawnWorker(String name, void Function(Isolate) keep) async {
      final completer = Completer<SendPort>();
      ready.add(completer);
      keep(await Isolate.spawn(_commandMain, [_responses.sendPort, _path], debugName: name));
      return completer.future;
    }

    _commands = await spawnWorker('everydesk-comandos', (i) => _commandIsolate = i);
    _cpCommands = await spawnWorker('everydesk-control-plane', (i) => _cpIsolate = i);
    _eventPort.listen((message) {
      if (message is SendPort) {
        _eventAcks = message;
        return;
      }
      if (message is! String) {
        return;
      }
      try {
        final decoded = jsonDecode(message);
        if (decoded is! List) {
          return;
        }
        for (final item in decoded) {
          final event = CoreEvent.fromJson(item as Map<String, dynamic>);
          if (event != null) {
            _events.add(event);
          }
        }
      } finally {
        // O isolate de eventos só busca o próximo lote depois deste: a saída do terminal mais rápida que
        // a tela se acumulava sem limite na porta deste isolate, e assim a contrapressão chega ao núcleo.
        _eventAcks?.send(null);
      }
    });
    _eventIsolate = await Isolate.spawn(_eventMain, [_eventPort.sendPort, _path], debugName: 'everydesk-eventos');
  }

  static void _commandMain(List<Object?> args) {
    final out = args[0]! as SendPort;
    final lib = NativeLibrary.open(args[1]! as String);
    final inbox = ReceivePort();
    out.send(inbox.sendPort);
    inbox.listen((message) {
      final request = message as List<Object?>;
      out.send([request[0], lib.roundTrip(request[1]! as String)]);
    });
  }

  static Future<void> _eventMain(List<Object?> args) async {
    final out = args[0]! as SendPort;
    final lib = NativeLibrary.open(args[1]! as String);
    final acks = ReceivePort();
    out.send(acks.sendPort);
    final delivered = StreamIterator<Object?>(acks);
    while (true) {
      final text = lib.poll(128, 250);
      final response = jsonDecode(text) as Map<String, dynamic>;
      final events = response['ok'];
      if (events is List && events.isNotEmpty) {
        out.send(jsonEncode(events));
        await delivered.moveNext();
      } else if (response.containsKey('error')) {
        sleep(const Duration(milliseconds: 200));
      }
    }
  }

  Future<Object?> _async(String method, [Map<String, Object?> args = const {}]) async {
    // Rede lenta (CP), transferências SFTP e cópias para a pasta de troca vão para o isolate
    // secundário, longe dos comandos rápidos.
    final slow = method.startsWith('cp_') || method.startsWith('sftp_') || method == 'send_file';
    final port = slow ? _cpCommands : _commands;
    if (port == null) {
      throw const EdError('Núcleo não inicializado.');
    }
    final id = _nextRequest++;
    final completer = Completer<String>();
    _pending[id] = completer;
    port.send([
      id,
      jsonEncode({'method': method, 'args': args}),
    ]);
    return decodeResponse(await completer.future);
  }

  /// Comando pelo isolate apropriado; usado também pelo serviço SSH.
  Future<Object?> command(String method, [Map<String, Object?> args = const {}]) => _async(method, args);

  /// Chamada síncrona sem resposta útil (input, escrita no terminal).
  void fireAndForget(String method, Map<String, Object?> args) => _fireAndForget(method, args);

  void _fireAndForget(String method, Map<String, Object?> args) {
    try {
      _lib.call(method, args);
    } on EdError {
      // Conexão encerrando: input perdido não tem o que recuperar.
    }
  }

  @override
  Stream<CoreEvent> get events => _events.stream;

  @override
  Future<List<CatalogEntry>> reasonCatalog() async {
    final list = await _async('reason_catalog') as List<dynamic>;
    return list.map((e) => CatalogEntry.fromJson(e as Map<String, dynamic>)).toList();
  }

  @override
  Future<List<ProfileSummary>> listProfiles() async {
    final list = await _async('list_profiles') as List<dynamic>;
    return list.map((e) => ProfileSummary.fromJson(e as Map<String, dynamic>)).toList();
  }

  @override
  Future<Map<String, dynamic>> getProfile(String id) async =>
      await _async('get_profile_json', {'profile_id': id}) as Map<String, dynamic>;

  @override
  Future<Map<String, dynamic>> newProfile(String name, String host) async =>
      await _async('new_profile_json', {'name': name, 'host': host}) as Map<String, dynamic>;

  @override
  Future<void> validateProfile(Map<String, dynamic> doc) => _async('validate_profile_json', {'json': doc});

  @override
  Future<String> saveProfile(Map<String, dynamic> doc) async =>
      await _async('save_profile_json', {'json': doc}) as String;

  @override
  Future<void> deleteProfile(String id) => _async('delete_profile', {'profile_id': id});

  @override
  Future<String> exportProfile(String id) async => await _async('export_profile', {'profile_id': id}) as String;

  @override
  Future<String> importProfile(String json) async => await _async('import_profile_json', {'json': json}) as String;

  @override
  Future<IdentityInfo> parseIdentity(String text) async =>
      IdentityInfo.fromJson(await _async('parse_identity', {'text': text}) as Map<String, dynamic>);

  @override
  Future<CameraList> listCameras() async => CameraList.fromJson(await _async('list_cameras') as Map<String, dynamic>);

  @override
  Future<void> pinCertificate(String profileId, String sha256, {bool gateway = false}) =>
      _async('pin_certificate', {'profile_id': profileId, 'sha256': sha256, 'gateway': gateway});

  @override
  Future<void> forgetCredentials(String profileId, String namespace) =>
      _async('forget_credentials', {'profile_id': profileId, 'namespace': namespace});

  @override
  Future<Map<String, dynamic>> getSettings() async => await _async('get_settings_json') as Map<String, dynamic>;

  @override
  Future<void> saveSettings(Map<String, dynamic> doc) => _async('save_settings_json', {'json': doc});

  @override
  Future<bool> traySet(Map<String, dynamic> model) async =>
      await _async('tray_set', {'model': model}) as bool? ?? false;

  @override
  Future<void> trayRemove() => _async('tray_remove');

  @override
  Future<Map<String, dynamic>> getUiPrefs() async => await _async('get_ui_prefs') as Map<String, dynamic>;

  @override
  Future<void> setUiPrefs(Map<String, dynamic> prefs) => _async('set_ui_prefs', {'json': prefs});

  @override
  Future<List<HistoryRecord>> history({int limit = 200}) async {
    final list = await _async('history_json', {'limit': limit}) as List<dynamic>;
    return list.map((e) => HistoryRecord.fromJson(e as Map<String, dynamic>)).toList();
  }

  @override
  Future<void> clearHistory() => _async('clear_history');

  @override
  Future<int> connect(
    String profileId, {
    required bool micPermission,
    Map<String, dynamic>? controls,
    DesktopSize? desktop,
    SessionMode? mode,
  }) async => await _async('connect', {
    'profile_id': profileId,
    'mic_permission_granted': micPermission,
    'controls': controls,
    if (desktop != null)
      'desktop': {'width': desktop.width, 'height': desktop.height, 'scale_percent': desktop.scalePercent},
    'mode': ?mode?.wire,
  }) as int;

  @override
  Future<void> setViewOnly(int connectionId, bool on) =>
      _async('set_view_only', {'connection_id': connectionId, 'on': on});

  @override
  Future<void> disconnect(int connectionId) => _async('disconnect', {'connection_id': connectionId});

  @override
  Future<void> reconnect(int connectionId) => _async('reconnect', {'connection_id': connectionId});

  @override
  Future<void> answerCredential(int promptId, String username, String password, bool remember) => _async(
    'answer_credential_prompt',
    {'prompt_id': promptId, 'username': username, 'password': password, 'remember': remember},
  );

  @override
  Future<void> cancelCredential(int promptId) => _async('cancel_credential_prompt', {'prompt_id': promptId});

  @override
  Future<void> answerPin(int promptId, bool pin) =>
      _async('answer_certificate_pin', {'prompt_id': promptId, 'pin': pin});

  @override
  bool sendKeyUsb(int connectionId, int usbHidUsage, bool pressed) {
    try {
      return _lib.call('send_key_usb', {
            'connection_id': connectionId,
            'usb_hid_usage': usbHidUsage,
            'pressed': pressed,
          }) as bool? ??
          false;
    } on EdError {
      return false;
    }
  }

  @override
  void sendScancode(int connectionId, int scancode, bool pressed) =>
      _fireAndForget('send_key', {'connection_id': connectionId, 'scancode': scancode, 'pressed': pressed});

  @override
  void sendUnicode(int connectionId, int codepoint, bool pressed) =>
      _fireAndForget('send_unicode', {'connection_id': connectionId, 'codepoint': codepoint, 'pressed': pressed});

  @override
  void sendMouseMove(int connectionId, int x, int y) =>
      _fireAndForget('send_mouse_move', {'connection_id': connectionId, 'x': x, 'y': y});

  @override
  void sendMouseButton(int connectionId, MouseButtonKind button, bool pressed) =>
      _fireAndForget('send_mouse_button', {'connection_id': connectionId, 'button': button.name, 'pressed': pressed});

  @override
  void sendWheel(int connectionId, {required bool vertical, required int delta}) =>
      _fireAndForget('send_wheel', {'connection_id': connectionId, 'vertical': vertical, 'delta': delta});

  @override
  void sendCtrlAltDel(int connectionId) => _fireAndForget('send_ctrl_alt_del', {'connection_id': connectionId});

  @override
  void releaseAllInput(int connectionId) => _fireAndForget('release_all_input', {'connection_id': connectionId});

  @override
  Future<void> resize(int connectionId, int width, int height, int scalePercent) => _async('resize', {
    'connection_id': connectionId,
    'width': width,
    'height': height,
    'scale_percent': scalePercent,
  });

  @override
  Future<void> setMicMuted(int connectionId, bool muted) =>
      _async('set_mic_muted', {'connection_id': connectionId, 'muted': muted});

  @override
  Future<void> enableMicrophone(int connectionId, {required bool permission}) =>
      _async('enable_microphone', {'connection_id': connectionId, 'permission_granted': permission});

  @override
  Future<void> setSoundVolume(int connectionId, int percent) =>
      _async('set_sound_volume', {'connection_id': connectionId, 'percent': percent});

  @override
  Future<void> setVisible(int connectionId, bool visible) =>
      _async('set_visible', {'connection_id': connectionId, 'visible': visible});

  @override
  Future<SessionFeatures> sessionFeatures(int connectionId) async => SessionFeatures.fromJson(
    await _async('session_features_json', {'connection_id': connectionId}) as Map<String, dynamic>,
  );

  @override
  Future<void> sendClipboardText(int connectionId, String text) =>
      _async('send_clipboard_text', {'connection_id': connectionId, 'text': text});

  @override
  Future<TransferResult> sendFile(int connectionId, String path) async => TransferResult.fromJson(
    await _async('send_file', {'connection_id': connectionId, 'path': path}) as Map<String, dynamic>,
  );

  @override
  Future<Map<String, dynamic>> fileTransferDefaults() async =>
      await _async('file_transfer_defaults_json') as Map<String, dynamic>;

  @override
  FrameInfo? frameInfo(int connectionId) {
    try {
      final info = _lib.call('frame_info', {'connection_id': connectionId});
      return info is Map<String, dynamic> ? FrameInfo.fromJson(info) : null;
    } on EdError {
      return null;
    }
  }

  @override
  FrameCopy? copyFrame(int connectionId) {
    final info = calloc<EdFrameInfo>();
    try {
      for (var attempt = 0; attempt < 2; attempt++) {
        final result = _lib._frameCopy(connectionId, _frameBuffer, _frameBufferLen, info);
        if (result == 1) {
          final ref = info.ref;
          final len = ref.stride * ref.height;
          return FrameCopy(
            width: ref.width,
            height: ref.height,
            stride: ref.stride,
            seq: ref.seq,
            bgra: Uint8List.fromList(_frameBuffer.asTypedList(len)),
          );
        }
        if (result != -1) {
          return null;
        }
        // Buffer pequeno: o tamanho certo veio em `info`; realoca e tenta de novo.
        if (_frameBuffer != nullptr) {
          malloc.free(_frameBuffer);
        }
        _frameBufferLen = info.ref.stride * info.ref.height;
        _frameBuffer = malloc<Uint8>(_frameBufferLen);
      }
      return null;
    } finally {
      calloc.free(info);
    }
  }

  @override
  Future<CpStatus> cpStatus() async => CpStatus.fromJson(await _async('cp_status') as Map<String, dynamic>);

  @override
  Future<CpStatus> cpEnroll(String url, String token, String? deviceName) async => CpStatus.fromJson(
    await _async('cp_enroll', {'url': url, 'token': token, 'device_name': deviceName}) as Map<String, dynamic>,
  );

  @override
  Future<CpLogin> cpStartLogin() async => CpLogin.fromJson(await _async('cp_start_login') as Map<String, dynamic>);

  @override
  Future<void> cpCancelLogin() => _async('cp_cancel_login');

  @override
  Future<void> cpLogout() => _async('cp_logout');

  @override
  Future<List<CpHost>> cpHosts() async {
    final list = await _async('cp_hosts_json') as List<dynamic>;
    return list.map((e) => CpHost.fromJson(e as Map<String, dynamic>)).toList();
  }

  @override
  Future<CpConnectResult> cpConnect(String hostId, String endpointId, String name, {SessionMode? mode}) async =>
      CpConnectResult.fromJson(
        await _async('cp_connect', {'host_id': hostId, 'endpoint_id': endpointId, 'name': name, 'mode': ?mode?.wire})
            as Map<String, dynamic>,
      );

  @override
  Future<CpSessionView> cpSession(String sessionId) async =>
      CpSessionView.fromJson(await _async('cp_session', {'session_id': sessionId}) as Map<String, dynamic>);

  @override
  Future<CpShareResult> cpShare(String sessionId, String scope, int minutes) async => CpShareResult.fromJson(
    await _async('cp_share', {'session_id': sessionId, 'scope': scope, 'minutes': minutes}) as Map<String, dynamic>,
  );

  @override
  Future<void> cpStopShare(String sessionId) => _async('cp_stop_share', {'session_id': sessionId});

  @override
  Future<void> dispose() async {
    _eventIsolate?.kill(priority: Isolate.immediate);
    _commandIsolate?.kill(priority: Isolate.immediate);
    _cpIsolate?.kill(priority: Isolate.immediate);
    _responses.close();
    _eventPort.close();
    if (_frameBuffer != nullptr) {
      malloc.free(_frameBuffer);
      _frameBuffer = nullptr;
    }
    await _events.close();
  }
}
