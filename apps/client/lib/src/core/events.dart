import 'dart:convert';
import 'dart:typed_data';

// Eventos do núcleo (`FfiEvent` no Rust), discriminados pelo campo `type`.

sealed class CoreEvent {
  const CoreEvent();

  /// `null` para pedidos (credencial, fixação), que se ligam ao perfil e não à conexão.
  int? get connectionId => null;

  static CoreEvent? fromJson(Map<String, dynamic> json) {
    int cid() => json['connection_id'] as int;
    String str(String key) => json[key] as String? ?? '';
    String? opt(String key) => json[key] as String?;
    switch (json['type']) {
      case 'stage':
        return StageEvent(
          cid(),
          json['attempt'] as int? ?? 1,
          str('stage'),
          str('status'),
          code: opt('code'),
          message: opt('message'),
        );
      case 'route_decided':
        return RouteDecided(cid(), str('route'));
      case 'connected':
        return Connected(cid(), json['attempt'] as int? ?? 1);
      case 'connect_failed':
        return ConnectFailed(
          cid(),
          str('stage'),
          str('code'),
          str('message'),
          presentedSha256: opt('presented_sha256'),
          pinnedSha256: opt('pinned_sha256'),
        );
      case 'certificate_pinned':
        return CertificatePinned(cid(), str('target'), str('sha256'));
      case 'certificate_rejected':
        return CertificateRejected(
          cid(),
          str('code'),
          str('target'),
          str('presented_sha256'),
          pinnedSha256: opt('pinned_sha256'),
        );
      case 'channel_state':
        return ChannelStateEvent(cid(), str('channel'), str('state'));
      case 'frame_ready':
        return FrameReady(cid(), json['seq'] as int? ?? 0);
      case 'metrics':
        return MetricsEvent(
          cid(),
          fps: (json['fps'] as num?)?.toDouble() ?? 0,
          rttMs: (json['rtt_ms'] as num?)?.toDouble(),
          bitrateKbps: (json['bitrate_kbps'] as num?)?.toDouble() ?? 0,
          decodeMs: (json['decode_ms'] as num?)?.toDouble() ?? 0,
          codec: opt('codec'),
          limitingFactor: str('limiting_factor'),
          limitingReason: str('limiting_reason'),
        );
      case 'microphone_muted':
        return MicrophoneMuted(cid(), json['muted'] as bool? ?? false);
      case 'sound_playing':
        return SoundPlaying(cid(), json['playing'] as bool? ?? false);
      case 'disconnected':
        return Disconnected(cid(), str('reason'), json['will_reconnect'] as bool? ?? false);
      case 'reconnecting':
        return Reconnecting(cid(), json['attempt'] as int? ?? 0, json['delay_ms'] as int? ?? 0);
      case 'resolution_changing':
        return ResolutionChanging(cid(), json['width'] as int? ?? 0, json['height'] as int? ?? 0);
      case 'reconnect_gave_up':
        return ReconnectGaveUp(
          cid(),
          json['attempts'] as int? ?? 0,
          json['elapsed_ms'] as int? ?? 0,
          retryable: json['retryable'] as bool? ?? true,
          failure: switch (opt('code')) {
            final code? => ConnectFailed(cid(), str('stage'), code, str('message')),
            null => null,
          },
        );
      case 'warning':
        return WarningEvent(cid(), str('code'), str('message'));
      case 'clipboard_text':
        return ClipboardTextEvent(cid(), str('text'));
      case 'cursor':
        final image = json['image'] as Map<String, dynamic>?;
        return HostCursorEvent(
          cid(),
          hidden: str('kind') == 'hidden',
          image: image == null
              ? null
              : HostCursorImage(
                  key: image['key'] as String,
                  width: image['width'] as int,
                  height: image['height'] as int,
                  hotX: image['hotspot_x'] as int,
                  hotY: image['hotspot_y'] as int,
                  bgra: base64Decode(image['bgra'] as String),
                ),
        );
      case 'remote_monitors':
        return RemoteMonitorsEvent(cid(), [
          for (final m in (json['monitors'] as List<dynamic>? ?? const []).cast<Map<String, dynamic>>())
            RemoteMonitor(
              left: m['left'] as int,
              top: m['top'] as int,
              width: m['width'] as int,
              height: m['height'] as int,
              primary: m['primary'] as bool? ?? false,
            ),
        ]);
      case 'audit':
        return AuditEvent(cid(), str('json'));
      case 'closed':
        return Closed(cid());
      case 'ssh_host_key_requested':
        return SshHostKeyRequested(
          promptId: json['prompt_id'] as int,
          profileName: str('profile_name'),
          host: str('host'),
          port: json['port'] as int? ?? 22,
          algorithm: str('algorithm'),
          fingerprint: str('fingerprint'),
        );
      case 'ssh_password_requested':
        return SshPasswordRequested(
          promptId: json['prompt_id'] as int,
          profileName: str('profile_name'),
          reason: str('reason'),
          canRemember: json['can_remember'] as bool? ?? false,
        );
      case 'ssh_connected':
        return SshConnected(json['terminal_id'] as int);
      case 'ssh_output':
        return SshOutput(json['terminal_id'] as int, base64Decode(str('data')));
      case 'ssh_exited':
        return SshExited(json['terminal_id'] as int, json['status'] as int?);
      case 'ssh_closed':
        return SshClosed(json['terminal_id'] as int, code: opt('code'), message: opt('message'));
      case 'ssh_host_key_rejected':
        return SshHostKeyRejected(json['terminal_id'] as int, str('code'), str('algorithm'), str('fingerprint'));
      case 'ssh_host_key_pinned':
        return SshHostKeyPinned(json['terminal_id'] as int, str('fingerprint'));
      case 'ssh_warning':
        return SshWarning(json['terminal_id'] as int, str('code'), str('message'));
      case 'tray_activated':
        return const TrayActivated();
      case 'tray_menu':
        return TrayMenuSelected(str('id'));
      case 'tray_availability':
        return TrayAvailability(available: json['available'] as bool? ?? false);
      case 'cp_login_finished':
        return CpLoginFinished(ok: json['ok'] as bool? ?? false, kind: opt('kind'), message: opt('message'));
      case 'credential_requested':
        return CredentialRequested(
          promptId: json['prompt_id'] as int,
          profileId: str('profile_id'),
          profileName: str('profile_name'),
          namespace: str('namespace'),
          suggestedUsername: opt('suggested_username'),
          reason: str('reason'),
          canRemember: json['can_remember'] as bool? ?? false,
        );
      case 'certificate_pin_requested':
        return CertificatePinRequested(
          promptId: json['prompt_id'] as int,
          profileId: str('profile_id'),
          target: str('target'),
          serverName: str('server_name'),
          sha256: str('sha256'),
          subject: str('subject'),
          issuer: str('issuer'),
          notBefore: _unix(json['not_before_unix']),
          notAfter: _unix(json['not_after_unix']),
        );
    }
    return null;
  }

  static DateTime? _unix(Object? value) => value is int ? DateTime.fromMillisecondsSinceEpoch(value * 1000) : null;
}

abstract class ConnectionEvent extends CoreEvent {
  const ConnectionEvent(this.id);

  final int id;

  @override
  int get connectionId => id;
}

class StageEvent extends ConnectionEvent {
  const StageEvent(super.id, this.attempt, this.stage, this.status, {this.code, this.message});
  final int attempt;
  final String stage;
  final String status;
  final String? code;
  final String? message;
}

class RouteDecided extends ConnectionEvent {
  const RouteDecided(super.id, this.route);
  final String route;
}

class Connected extends ConnectionEvent {
  const Connected(super.id, this.attempt);
  final int attempt;
}

class ConnectFailed extends ConnectionEvent {
  const ConnectFailed(super.id, this.stage, this.code, this.message, {this.presentedSha256, this.pinnedSha256});
  final String stage;
  final String code;
  final String message;
  final String? presentedSha256;
  final String? pinnedSha256;
}

class CertificatePinned extends ConnectionEvent {
  const CertificatePinned(super.id, this.target, this.sha256);
  final String target;
  final String sha256;
}

class CertificateRejected extends ConnectionEvent {
  const CertificateRejected(super.id, this.code, this.target, this.presentedSha256, {this.pinnedSha256});
  final String code;
  final String target;
  final String presentedSha256;
  final String? pinnedSha256;
}

class ChannelStateEvent extends ConnectionEvent {
  const ChannelStateEvent(super.id, this.channel, this.state);
  final String channel;
  final String state;
}

class FrameReady extends ConnectionEvent {
  const FrameReady(super.id, this.seq);
  final int seq;
}

class MetricsEvent extends ConnectionEvent {
  const MetricsEvent(
    super.id, {
    required this.fps,
    required this.rttMs,
    required this.bitrateKbps,
    required this.decodeMs,
    required this.codec,
    required this.limitingFactor,
    required this.limitingReason,
  });
  final double fps;
  final double? rttMs;
  final double bitrateKbps;
  final double decodeMs;
  final String? codec;
  final String limitingFactor;
  final String limitingReason;
}

/// O som do host começou ou parou de sair neste aparelho.
class SoundPlaying extends ConnectionEvent {
  const SoundPlaying(super.id, this.playing);

  final bool playing;
}

class MicrophoneMuted extends ConnectionEvent {
  const MicrophoneMuted(super.id, this.muted);
  final bool muted;
}

class Disconnected extends ConnectionEvent {
  const Disconnected(super.id, this.reason, this.willReconnect);
  final String reason;
  final bool willReconnect;
}

class Reconnecting extends ConnectionEvent {
  const Reconnecting(super.id, this.attempt, this.delayMs);
  final int attempt;
  final int delayMs;
}

/// Reconexão no tamanho novo da janela: o servidor não muda a resolução de uma sessão aberta.
class ResolutionChanging extends ConnectionEvent {
  const ResolutionChanging(super.id, this.width, this.height);
  final int width;
  final int height;
}

class ReconnectGaveUp extends ConnectionEvent {
  const ReconnectGaveUp(super.id, this.attempts, this.elapsedMs, {this.retryable = true, this.failure});
  final int attempts;
  final int elapsedMs;

  /// Falso quando insistir não resolve: senha ou certificado recusado, acesso vencido.
  final bool retryable;

  /// Motivo da última tentativa; `null` quando o prazo acabou antes dela.
  final ConnectFailed? failure;
}

class WarningEvent extends ConnectionEvent {
  const WarningEvent(super.id, this.code, this.message);
  final String code;
  final String message;
}

/// Texto que o host copiou: vai só para a área de transferência do sistema, nunca para log.
class ClipboardTextEvent extends ConnectionEvent {
  const ClipboardTextEvent(super.id, this.text);
  final String text;

  @override
  String toString() => 'ClipboardTextEvent(${text.length} caracteres)';
}

/// Cursor que o host pede para a tela remota: imagem, escondido ou, sem nenhum dos dois, a seta
/// padrão do sistema.
class HostCursorEvent extends ConnectionEvent {
  const HostCursorEvent(super.id, {this.hidden = false, this.image});
  final bool hidden;
  final HostCursorImage? image;
}

/// BGRA sem alfa pré-multiplicado, linhas de cima para baixo. A chave identifica o conteúdo.
class HostCursorImage {
  const HostCursorImage({
    required this.key,
    required this.width,
    required this.height,
    required this.hotX,
    required this.hotY,
    required this.bgra,
  });

  final String key;
  final int width;
  final int height;
  final int hotX;
  final int hotY;
  final Uint8List bgra;

  @override
  String toString() => 'HostCursorImage($key, ${width}x$height)';
}

/// Monitores do host dentro do quadro, a cada ativação; vazio quando o host não informa.
class RemoteMonitorsEvent extends ConnectionEvent {
  const RemoteMonitorsEvent(super.id, this.monitors);
  final List<RemoteMonitor> monitors;
}

/// Retângulo de um monitor do host, em pixels do quadro.
class RemoteMonitor {
  const RemoteMonitor({
    required this.left,
    required this.top,
    required this.width,
    required this.height,
    this.primary = false,
  });

  final int left;
  final int top;
  final int width;
  final int height;
  final bool primary;

  @override
  bool operator ==(Object other) =>
      other is RemoteMonitor &&
      other.left == left &&
      other.top == top &&
      other.width == width &&
      other.height == height &&
      other.primary == primary;

  @override
  int get hashCode => Object.hash(left, top, width, height, primary);
}

class AuditEvent extends ConnectionEvent {
  const AuditEvent(super.id, this.json);
  final String json;
}

class Closed extends ConnectionEvent {
  const Closed(super.id);
}

class CredentialRequested extends CoreEvent {
  const CredentialRequested({
    required this.promptId,
    required this.profileId,
    required this.profileName,
    required this.namespace,
    required this.suggestedUsername,
    required this.reason,
    required this.canRemember,
  });
  final int promptId;
  final String profileId;
  final String profileName;

  /// `host` ou `gateway`: identidades separadas (SEC-12), rotuladas assim na UI.
  final String namespace;
  final String? suggestedUsername;
  final String reason;
  final bool canRemember;
}

class CertificatePinRequested extends CoreEvent {
  const CertificatePinRequested({
    required this.promptId,
    required this.profileId,
    required this.target,
    required this.serverName,
    required this.sha256,
    required this.subject,
    required this.issuer,
    required this.notBefore,
    required this.notAfter,
  });
  final int promptId;
  final String profileId;
  final String target;
  final String serverName;
  final String sha256;
  final String subject;
  final String issuer;
  final DateTime? notBefore;
  final DateTime? notAfter;
}

/// Bandeja do app (T-236): clique no ícone, item do menu e bandeja que some ou volta.
sealed class TrayEvent extends CoreEvent {
  const TrayEvent();
}

class TrayActivated extends TrayEvent {
  const TrayActivated();
}

class TrayMenuSelected extends TrayEvent {
  const TrayMenuSelected(this.id);
  final String id;
}

class TrayAvailability extends TrayEvent {
  const TrayAvailability({required this.available});
  final bool available;
}

/// Fim do login por device code no Control Plane.
class CpLoginFinished extends CoreEvent {
  const CpLoginFinished({required this.ok, this.kind, this.message});
  final bool ok;
  final String? kind;
  final String? message;
}

/// Eventos do terminal SSH (tela 6); nenhum carrega senha, e a saída nunca vai para log.
sealed class SshEvent extends CoreEvent {
  const SshEvent();
}

class SshHostKeyRequested extends SshEvent {
  const SshHostKeyRequested({
    required this.promptId,
    required this.profileName,
    required this.host,
    required this.port,
    required this.algorithm,
    required this.fingerprint,
  });
  final int promptId;
  final String profileName;
  final String host;
  final int port;
  final String algorithm;
  final String fingerprint;
}

class SshPasswordRequested extends SshEvent {
  const SshPasswordRequested({
    required this.promptId,
    required this.profileName,
    required this.reason,
    required this.canRemember,
  });
  final int promptId;
  final String profileName;

  /// `missing`, `rejected` ou `vault_unavailable`.
  final String reason;
  final bool canRemember;
}

abstract class SshTerminalEvent extends SshEvent {
  const SshTerminalEvent(this.terminalId);
  final int terminalId;
}

class SshConnected extends SshTerminalEvent {
  const SshConnected(super.terminalId);
}

class SshOutput extends SshTerminalEvent {
  const SshOutput(super.terminalId, this.data);
  final Uint8List data;
}

class SshExited extends SshTerminalEvent {
  const SshExited(super.terminalId, this.status);
  final int? status;
}

class SshClosed extends SshTerminalEvent {
  const SshClosed(super.terminalId, {this.code, this.message});
  final String? code;
  final String? message;
}

class SshHostKeyRejected extends SshTerminalEvent {
  const SshHostKeyRejected(super.terminalId, this.code, this.algorithm, this.fingerprint);
  final String code;
  final String algorithm;
  final String fingerprint;
}

class SshHostKeyPinned extends SshTerminalEvent {
  const SshHostKeyPinned(super.terminalId, this.fingerprint);
  final String fingerprint;
}

class SshWarning extends SshTerminalEvent {
  const SshWarning(super.terminalId, this.code, this.message);
  final String code;
  final String message;
}
