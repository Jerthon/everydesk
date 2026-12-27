import 'dart:io';

import 'package:everydesk_host/everydesk_host.dart';
import 'package:material_ui/material_ui.dart';

import 'src/app/app.dart';
import 'src/app/services.dart';
import 'src/core/native_core.dart';
import 'src/core/native_ssh.dart';

Future<void> main(List<String> args) async {
  WidgetsFlutterBinding.ensureInitialized();
  final NativeCoreApi core;
  try {
    core = await NativeCoreApi.open();
  } catch (error) {
    runApp(StartupErrorApp(error: error));
    return;
  }
  final services = await AppServices.create(core, ssh: NativeSshService(core));
  // O lado "Este computador" conversa com o everydesk-agentd, que só existe no Linux; no Windows o
  // servidor é o RDP nativo e no Android não há host.
  final host = Platform.isLinux ? HostState(DbusAgentApi.system()) : null;
  runApp(EverydeskApp(services: services, host: host, background: args.contains('--background')));
}
