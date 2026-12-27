import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../app/services.dart';
import 'control_plane.dart';
import 'widgets/common.dart';
import 'widgets/language.dart';

/// Privacidade e desempenho. Configurações do núcleo (`settings.json`,
/// validadas pelo core) e preferências só da UI ficam separadas.
class SettingsScreen extends StatefulWidget {
  const SettingsScreen({super.key});

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  Map<String, dynamic>? _settings;
  final _clientName = TextEditingController();
  final _networks = TextEditingController();
  final _vpn = TextEditingController();
  Map<String, dynamic> _transfer = const {};
  final _maxMb = TextEditingController();
  final _allowed = TextEditingController();
  final _blocked = TextEditingController();
  String? _error;
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  @override
  void dispose() {
    _clientName.dispose();
    _networks.dispose();
    _vpn.dispose();
    _maxMb.dispose();
    _allowed.dispose();
    _blocked.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    final core = AppScope.read(context).core;
    final settings = await core.getSettings();
    final transfer = settings['file_transfer'] as Map<String, dynamic>? ?? await core.fileTransferDefaults();
    if (!mounted) {
      return;
    }
    setState(() {
      _settings = settings;
      _clientName.text = settings['client_name'] as String? ?? '';
      _networks.text = ((settings['internal_networks'] as List?) ?? const []).join('\n');
      _vpn.text = ((settings['vpn_interface_prefixes'] as List?) ?? const []).join(', ');
      _transfer = transfer;
      _maxMb.text = '${transfer['max_file_mb'] ?? ''}';
      _allowed.text = ((transfer['allowed_extensions'] as List?) ?? const []).join(', ');
      _blocked.text = ((transfer['blocked_extensions'] as List?) ?? const []).join(', ');
    });
  }

  static List<String> _list(String text) =>
      text.split(RegExp(r'[\s,;]+')).map((s) => s.trim()).where((s) => s.isNotEmpty).toList();

  Future<void> _saveCore() async {
    final l = AppLocalizations.of(context);
    final settings = Map<String, dynamic>.from(_settings!);
    settings['client_name'] = _clientName.text.trim();
    settings['internal_networks'] = _list(_networks.text);
    settings['vpn_interface_prefixes'] = _list(_vpn.text);
    // No corporativo o core ignora a escolha local; o que já estava salvo fica como está.
    if (settings['policy'] != 'corporate') {
      String bare(String ext) => ext.replaceFirst(RegExp(r'^\.+'), '');
      settings['file_transfer'] = {
        'client_to_host': _transfer['client_to_host'] == true,
        'host_to_client': _transfer['host_to_client'] == true,
        // Inválido vira 0 para o core recusar com a mensagem de faixa.
        'max_file_mb': int.tryParse(_maxMb.text.trim()) ?? 0,
        'allowed_extensions': _list(_allowed.text).map(bare).toList(),
        'blocked_extensions': _list(_blocked.text).map(bare).toList(),
      };
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      await AppScope.read(context).core.saveSettings(settings);
      if (mounted) {
        setState(() => _settings = settings);
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(l.settingsSaved)));
      }
    } catch (e) {
      if (mounted) {
        setState(() => _error = errorText(context, e));
      }
    } finally {
      if (mounted) {
        setState(() => _saving = false);
      }
    }
  }

  Future<void> _setPolicy(String policy) async {
    final l = AppLocalizations.of(context);
    if (policy == 'personal' && _settings?['policy'] == 'corporate') {
      final ok = await confirm(context, title: l.policyDowngradeTitle, body: l.policyDowngradeBody, action: l.change);
      if (!ok) {
        return;
      }
    }
    setState(() => _settings = {...?_settings, 'policy': policy});
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final services = AppScope.of(context);
    final prefs = services.prefs;
    final settings = _settings;
    return Scaffold(
      appBar: AppBar(title: Text(l.settingsTitle)),
      body: settings == null
          ? Center(child: CircularProgressIndicator(semanticsLabel: l.loading))
          : ListView(
              padding: const EdgeInsets.all(16),
              children: [
                Center(
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 760),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        _title(l.sectionAppearance),
                        DropdownButtonFormField<ThemeChoice>(
                          isExpanded: true,
                          initialValue: prefs.theme,
                          decoration: InputDecoration(labelText: l.theme),
                          items: [
                            for (final t in ThemeChoice.values)
                              DropdownMenuItem(value: t, child: Text(l.themeName(t.name))),
                          ],
                          onChanged: (t) => services.updatePrefs(prefs.copyWith(theme: t)),
                        ),
                        const SizedBox(height: 12),
                        DropdownButtonFormField<LanguageChoice>(
                          isExpanded: true,
                          initialValue: prefs.language,
                          decoration: InputDecoration(labelText: l.language),
                          items: [
                            for (final c in LanguageChoice.values) DropdownMenuItem(value: c, child: LanguageLabel(c)),
                          ],
                          onChanged: (c) => services.updatePrefs(prefs.copyWith(language: c)),
                        ),
                        _title(l.panelKeyboard),
                        SwitchListTile(
                          value: prefs.captureShortcuts,
                          onChanged: (v) => services.updatePrefs(prefs.copyWith(captureShortcuts: v)),
                          title: Text(l.captureShortcuts),
                          subtitle: Text(l.captureShortcutsHelp),
                        ),
                        ListTile(
                          title: Text(l.releaseKey),
                          trailing: DropdownButton<ReleaseKey>(
                            value: prefs.releaseKey,
                            items: [
                              for (final k in ReleaseKey.values)
                                DropdownMenuItem(value: k, child: Text(l.releaseKeyName(k.name))),
                            ],
                            onChanged: (k) => services.updatePrefs(prefs.copyWith(releaseKey: k)),
                          ),
                        ),
                        if (isMobilePlatform) ...[
                          _title(l.sectionTouch),
                          ListTile(
                            title: Text(l.scrollSpeed),
                            subtitle: Text(l.scrollSpeedHelp),
                            trailing: Text(l.scrollSpeedValue(prefs.scrollSpeed)),
                          ),
                          Slider(
                            key: const Key('scroll-speed'),
                            value: prefs.scrollSpeed,
                            min: UiPrefs.minScrollSpeed,
                            max: UiPrefs.maxScrollSpeed,
                            divisions: 7,
                            label: l.scrollSpeedValue(prefs.scrollSpeed),
                            semanticFormatterCallback: l.scrollSpeedValue,
                            onChanged: (v) => services.updatePrefs(prefs.copyWith(scrollSpeed: v)),
                          ),
                        ],
                        _title(l.sectionPrivacy),
                        DropdownButtonFormField<String>(
                          isExpanded: true,
                          initialValue: settings['policy'] as String? ?? 'personal',
                          decoration: InputDecoration(labelText: l.policyProfile, helperText: l.policyProfileHelp),
                          items: [
                            for (final p in ['personal', 'corporate'])
                              DropdownMenuItem(value: p, child: Text(l.policyName(p))),
                          ],
                          onChanged: (p) => _setPolicy(p ?? 'personal'),
                        ),
                        const SizedBox(height: 12),
                        TextField(
                          controller: _clientName,
                          maxLength: 15,
                          decoration: InputDecoration(labelText: l.clientName, helperText: l.clientNameHelp),
                        ),
                        const SizedBox(height: 12),
                        Text(l.historyRetentionNote),
                        Align(
                          alignment: Alignment.centerLeft,
                          child: TextButton.icon(
                            onPressed: () async {
                              final ok = await confirm(
                                context,
                                title: l.clearHistoryTitle,
                                body: l.clearHistoryBody,
                                action: l.clearHistory,
                              );
                              if (ok) {
                                await services.core.clearHistory();
                              }
                            },
                            icon: const Icon(Icons.delete_sweep_outlined),
                            label: Text(l.clearHistory),
                          ),
                        ),
                        _title(l.sectionPerformance),
                        SwitchListTile(
                          value: settings['auto_reconnect'] as bool? ?? true,
                          onChanged: (v) => setState(() => _settings = {...settings, 'auto_reconnect': v}),
                          title: Text(l.autoReconnect),
                          subtitle: Text(l.autoReconnectHelp),
                        ),
                        TextField(
                          controller: _networks,
                          minLines: 2,
                          maxLines: 6,
                          decoration: InputDecoration(
                            labelText: l.internalNetworks,
                            helperText: l.internalNetworksHelp,
                          ),
                        ),
                        const SizedBox(height: 12),
                        TextField(
                          controller: _vpn,
                          decoration: InputDecoration(labelText: l.vpnPrefixes, helperText: l.vpnPrefixesHelp),
                        ),
                        SwitchListTile(
                          value: prefs.showMetrics,
                          onChanged: (v) => services.updatePrefs(prefs.copyWith(showMetrics: v)),
                          title: Text(l.showMetrics),
                        ),
                        _title(l.sectionFileTransfer),
                        ..._fileTransfer(l, corporate: settings['policy'] == 'corporate'),
                        if (_error != null) ReasonCard(code: null, fallbackMessage: _error),
                        const SizedBox(height: 12),
                        Align(
                          alignment: Alignment.centerRight,
                          child: FilledButton.icon(
                            onPressed: _saving ? null : _saveCore,
                            icon: const Icon(Icons.save_outlined),
                            label: Text(l.save),
                          ),
                        ),
                        _title(l.sectionControlPlane),
                        const ControlPlaneSettings(),
                        _title(l.sectionAbout),
                        ListTile(
                          leading: Image.asset('assets/brand/mark.png', height: 32, excludeFromSemantics: true),
                          title: const Text('EveryDesk'),
                          subtitle: Text(l.engineInfo(services.core.engineName)),
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
    );
  }

  List<Widget> _fileTransfer(AppLocalizations l, {required bool corporate}) {
    if (corporate) {
      return [Text(l.fileTransferCorporate)];
    }
    return [
      Text(l.fileTransferHelp),
      SwitchListTile(
        key: const Key('transfer-send'),
        value: _transfer['client_to_host'] == true,
        onChanged: (v) => setState(() => _transfer = {..._transfer, 'client_to_host': v}),
        title: Text(l.transferSend),
      ),
      SwitchListTile(
        key: const Key('transfer-receive'),
        value: _transfer['host_to_client'] == true,
        onChanged: (v) => setState(() => _transfer = {..._transfer, 'host_to_client': v}),
        title: Text(l.transferReceive),
      ),
      TextField(
        key: const Key('transfer-max-mb'),
        controller: _maxMb,
        keyboardType: TextInputType.number,
        inputFormatters: [FilteringTextInputFormatter.digitsOnly],
        decoration: InputDecoration(labelText: l.transferMaxMb),
      ),
      const SizedBox(height: 12),
      TextField(
        key: const Key('transfer-allowed'),
        controller: _allowed,
        decoration: InputDecoration(labelText: l.transferAllowed, helperText: l.transferAllowedHelp),
      ),
      const SizedBox(height: 12),
      TextField(
        key: const Key('transfer-blocked'),
        controller: _blocked,
        minLines: 1,
        maxLines: 3,
        decoration: InputDecoration(labelText: l.transferBlocked, helperText: l.transferBlockedHelp),
      ),
    ];
  }

  Widget _title(String text) => Padding(
    padding: const EdgeInsets.only(top: 24, bottom: 8),
    child: Semantics(header: true, child: Text(text, style: Theme.of(context).textTheme.titleMedium)),
  );
}
