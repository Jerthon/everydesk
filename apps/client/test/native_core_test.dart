import 'dart:io';

import 'package:everydesk_client/src/core/events.dart';
import 'package:everydesk_client/src/core/native_core.dart';
import 'package:flutter_test/flutter_test.dart';

/// Ponte nativa de verdade, com a biblioteca do `cargo build -p everydesk-ffi` (ou a de `EVERYDESK_FFI_LIB`);
/// sem ela, o teste fica de fora.
void main() {
  final lib =
      Platform.environment['EVERYDESK_FFI_LIB'] ?? '${Directory.current.path}/../../target/debug/libeverydesk_ffi.so';

  test('lotes de eventos seguidos chegam com o isolate principal confirmando cada um', () async {
    final config = await Directory.systemTemp.createTemp('everydesk-native-');
    addTearDown(() => config.delete(recursive: true));
    final core = await NativeCoreApi.open(path: lib, configDir: config.path);
    addTearDown(core.dispose);
    final doc = await core.newProfile('porta fechada', '127.0.0.1');
    (doc['target'] as Map<String, dynamic>)['port'] = 1;
    final profileId = await core.saveProfile(doc);

    // Cada tentativa só produz eventos depois de a anterior ter os seus entregues: sem a confirmação do
    // principal, o isolate de eventos pararia no primeiro lote.
    final seen = <int>{};
    final subscription = core.events.listen((event) {
      if (event is ConnectionEvent) {
        seen.add(event.id);
      }
    });
    addTearDown(subscription.cancel);
    for (var attempt = 0; attempt < 3; attempt++) {
      final id = await core.connect(profileId, micPermission: false);
      final deadline = DateTime.now().add(const Duration(seconds: 20));
      while (!seen.contains(id)) {
        expect(DateTime.now().isBefore(deadline), isTrue, reason: 'sem eventos da conexão $id');
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      await core.disconnect(id).catchError((Object _) {});
    }
  }, skip: File(lib).existsSync() ? false : 'biblioteca nativa ausente: $lib');
}
