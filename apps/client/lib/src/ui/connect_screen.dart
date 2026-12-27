import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../app/services.dart';
import '../core/models.dart';
import 'mobile_session_screen.dart';
import 'widgets/common.dart';

/// Conexão e diagnóstico, com cada etapa e o erro `ED-*` de quem falhou.
class ConnectScreen extends StatefulWidget {
  const ConnectScreen({super.key, required this.controller});

  final ConnectionController controller;

  @override
  State<ConnectScreen> createState() => _ConnectScreenState();
}

const _stageOrder = ['route', 'gateway', 'tls', 'nla', 'channels', 'session'];

class _ConnectScreenState extends State<ConnectScreen> {
  bool _opened = false;

  @override
  void initState() {
    super.initState();
    widget.controller.addListener(_onChange);
    WidgetsBinding.instance.addPostFrameCallback((_) => _onChange());
  }

  @override
  void dispose() {
    widget.controller.removeListener(_onChange);
    super.dispose();
  }

  void _onChange() {
    if (!mounted) {
      return;
    }
    final c = widget.controller;
    if (!_opened && c.phase == ConnectionPhase.connected) {
      _opened = true;
      unawaited(Navigator.of(context).pushReplacement(MaterialPageRoute(builder: (_) => sessionScreenFor(c))));
      return;
    }
    setState(() {});
  }

  Future<void> _cancel() async {
    final services = AppScope.read(context);
    try {
      await services.core.disconnect(widget.controller.id);
    } catch (_) {
      // Já encerrada: nada a cancelar.
    }
    if (mounted) {
      Navigator.of(context).pop();
    }
  }

  Future<void> _retry() => _reconnect(widget.controller.profile);

  Future<void> _reconnect(ProfileSummary profile) async {
    final controller = await AppScope.read(context)
        .connect(profile, desktop: deviceDesktop(context), mode: widget.controller.mode);
    if (mounted) {
      await Navigator.of(context)
          .pushReplacement(MaterialPageRoute(builder: (_) => ConnectScreen(controller: controller)));
    }
  }

  /// O cliente não abre mão do NLA sozinho: a opção do perfil só muda com este clique.
  Future<void> _useAccountPassword() async {
    final core = AppScope.read(context).core;
    final id = widget.controller.profile.id;
    try {
      final doc = await core.getProfile(id);
      await core.saveProfile({...doc, 'system_login': true});
      final profile = (await core.listProfiles()).firstWhere((p) => p.id == id);
      if (mounted) {
        await _reconnect(profile);
      }
    } on EdError catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(errorText(context, e))));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final c = widget.controller;
    final failure = c.failure;
    final mode = c.sessionMode;
    // Perfil corporativo vem do Control Plane e não é editado aqui.
    final offerAccountPassword = failure?.code == 'ED-PROTO-002' && !c.profile.systemLogin && c.cpSessionId == null;
    return Scaffold(
      appBar: AppBar(title: Text(l.connectingTo(c.profile.name))),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 640),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Text('${c.profile.host}:${c.profile.port}', style: Theme.of(context).textTheme.titleMedium),
                      ModeBadge(mode: mode),
                      if (c.route != null) Chip(label: Text(l.routeLabel(c.route!))),
                    ],
                  ),
                  const SizedBox(height: 16),
                  Card(
                    child: Column(
                      children: [for (final stage in _stageOrder) _StageRow(stage: stage, status: _statusOf(stage))],
                    ),
                  ),
                  const SizedBox(height: 16),
                  if (failure != null)
                    ReasonCard(
                      code: failure.code,
                      fallbackMessage: failure.message,
                      detail: failure.message,
                      actions: [
                        if (offerAccountPassword) ...[
                          Tooltip(
                            message: l.useAccountPasswordHelp,
                            child: FilledButton.icon(
                              onPressed: _useAccountPassword,
                              icon: const Icon(Icons.key),
                              label: Text(l.useAccountPassword),
                            ),
                          ),
                          OutlinedButton.icon(onPressed: _retry, icon: const Icon(Icons.refresh), label: Text(l.retry)),
                        ] else
                          FilledButton.icon(onPressed: _retry, icon: const Icon(Icons.refresh), label: Text(l.retry)),
                        OutlinedButton(onPressed: () => Navigator.of(context).pop(), child: Text(l.back)),
                      ],
                    ),
                  if (failure?.presentedSha256 != null) ...[
                    const SizedBox(height: 12),
                    Card(
                      child: Padding(
                        padding: const EdgeInsets.all(16),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(l.certificatePresented, style: Theme.of(context).textTheme.labelLarge),
                            FingerprintText(failure!.presentedSha256!),
                            if (failure.pinnedSha256 != null) ...[
                              const SizedBox(height: 8),
                              Text(l.certificatePinnedValue, style: Theme.of(context).textTheme.labelLarge),
                              FingerprintText(failure.pinnedSha256!),
                            ],
                            const SizedBox(height: 8),
                            Text(l.pinCompareWarning),
                          ],
                        ),
                      ),
                    ),
                  ],
                  if (c.phase == ConnectionPhase.connecting || c.phase == ConnectionPhase.reconnecting) ...[
                    const SizedBox(height: 24),
                    Center(child: CircularProgressIndicator(semanticsLabel: l.connecting)),
                    const SizedBox(height: 24),
                    Center(
                      child: OutlinedButton(onPressed: _cancel, child: Text(l.cancel)),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  StageStatus? _statusOf(String stage) {
    for (final s in widget.controller.stages) {
      if (s.stage == stage) {
        return s;
      }
    }
    return null;
  }
}

class _StageRow extends StatelessWidget {
  const _StageRow({required this.stage, required this.status});

  final String stage;
  final StageStatus? status;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final value = status?.status ?? 'pending';
    final (icon, color) = switch (value) {
      'succeeded' => (Icons.check_circle, Colors.green.shade700),
      'failed' => (Icons.cancel, scheme.error),
      'started' => (Icons.timelapse, scheme.primary),
      'skipped' => (Icons.remove_circle_outline, scheme.outline),
      _ => (Icons.radio_button_unchecked, scheme.outline),
    };
    return MergeSemantics(
      child: ListTile(
        leading: Icon(icon, color: color),
        title: Text(l.stageName(stage)),
        trailing: Text(status?.code ?? l.stageStatus(value)),
      ),
    );
  }
}
