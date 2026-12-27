import 'package:everydesk_catalog/everydesk_catalog.dart';

import 'models.dart';

/// Catálogo `ED-*`: o português vem do core em tempo de execução (fonte única) e o pacote
/// everydesk_catalog cobre as traduções e códigos de versões novas do core.
class ReasonCatalog {
  ReasonCatalog(Iterable<CatalogEntry> entries) : _core = {for (final e in entries) e.code: e};

  final Map<String, CatalogEntry> _core;

  CatalogEntry? lookup(String? code, {required String languageCode}) {
    if (code == null) {
      return null;
    }
    final fromCore = _core[code];
    if (languageCode == 'pt' && fromCore != null) {
      return fromCore;
    }
    final shared = reasonEntry(code, languageCode);
    if (shared != null) {
      return CatalogEntry(code: shared.code, message: shared.message, remediation: shared.remediation);
    }
    return fromCore;
  }

  int get length => _core.length;
}
