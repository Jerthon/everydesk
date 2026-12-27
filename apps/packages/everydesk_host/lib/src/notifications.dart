import 'package:dbus/dbus.dart';

/// Notificações da área de trabalho (`org.freedesktop.Notifications`). Quem está na sessão remota precisa
/// saber quando a tela física passa a mostrar a sessão ou quando ela foi bloqueada por segurança.
abstract class DesktopNotifier {
  /// Devolve o id da notificação, para a próxima do mesmo assunto substituí-la.
  Future<int> notify({
    required String summary,
    required String body,
    String icon = 'org.everydesk.EveryDesk',
    int replaces = 0,
    bool critical = false,
    int timeoutMs = 8000,
  });
}

class DbusDesktopNotifier implements DesktopNotifier {
  DBusClient? _client;

  @override
  Future<int> notify({
    required String summary,
    required String body,
    String icon = 'org.everydesk.EveryDesk',
    int replaces = 0,
    bool critical = false,
    int timeoutMs = 8000,
  }) async {
    try {
      final client = _client ??= DBusClient.session();
      final reply =
          await DBusRemoteObject(
            client,
            name: 'org.freedesktop.Notifications',
            path: DBusObjectPath('/org/freedesktop/Notifications'),
          ).callMethod('org.freedesktop.Notifications', 'Notify', [
            const DBusString('EveryDesk'),
            DBusUint32(replaces),
            DBusString(icon),
            DBusString(summary),
            DBusString(body),
            DBusArray.string(const []),
            DBusDict.stringVariant({'urgency': DBusByte(critical ? 2 : 1), 'resident': DBusBoolean(critical)}),
            DBusInt32(critical ? 0 : timeoutMs),
          ], replySignature: DBusSignature('u'));
      return reply.values.first.asUint32();
    } on Exception {
      // Sessão sem servidor de notificações: o estado continua no ícone da bandeja.
      return replaces;
    }
  }
}
