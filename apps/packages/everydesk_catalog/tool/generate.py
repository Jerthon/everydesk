# Regenera lib/everydesk_catalog.dart: português de crates/everydesk-core/src/reason.rs e inglês
# preservado do próprio arquivo. Uso: python3 -I tool/generate.py <raiz-do-repositório>
import re, sys
root = sys.argv[1]
reason = open(f'{root}/crates/everydesk-core/src/reason.rs').read()
lit = r'"((?:[^"\\]|\\.)*)"'
entries = re.findall(r'\b([A-Z][A-Za-z0-9]+)\s*=\s*' + lit + r',\s*' + lit + r',\s*' + lit + r';', reason)
def unrust(s):
    return s.replace('\\"', '"').replace('\\\\', '\\')
pt = [(code, unrust(msg), unrust(rem)) for _, code, msg, rem in entries]
dart_old = open(sys.argv[2] if len(sys.argv) > 2 else f'{root}/apps/packages/everydesk_catalog/lib/everydesk_catalog.dart').read()
dstr = r"""(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")"""
def undart(single, double):
    raw = single if single is not None else double
    return re.sub(r'\\(.)', lambda m: m.group(1), raw)
en = {}
pattern = r"'(ED-[A-Z]+-\d+)':\s*\(\s*" + dstr + r"\s*,\s*(?:(null)|" + dstr + r")\s*,?\s*\)"
for m in re.finditer(pattern, dart_old, re.S):
    message = undart(m.group(2), m.group(3))
    remediation = None if m.group(4) else undart(m.group(5), m.group(6))
    en[m.group(1)] = (message, remediation)
def dart(s):
    if s is None or s == '':
        return 'null'
    return "'" + s.replace('\\', '\\\\').replace("'", "\\'").replace('$', '\\$') + "'"
missing = [c for c, _, _ in pt if c not in en]
out = ['// GERADO a partir de crates/everydesk-core/src/reason.rs (português) e da tabela de tradução.',
       '// O teste `dart_catalog_matches_core` do crate everydesk-ffi falha se divergir do core.',
       '// Fora do dart format: o teste procura cada mensagem em português na linha do código.',
       '// dart format off',
       '',
       "import 'reason_es.dart';",
       '',
       'class ReasonEntry {',
       '  const ReasonEntry(this.code, this.message, this.remediation);',
       '  final String code;',
       '  final String message;',
       '  final String? remediation;',
       '}',
       '',
       '/// Texto do código no idioma pedido; a tradução que falta cai para o português. O espanhol fica em',
       '/// reason_es.dart, fora deste arquivo gerado.',
       'ReasonEntry? reasonEntry(String? code, String languageCode) {',
       '  if (code == null) {',
       '    return null;',
       '  }',
       '  final translated = switch (languageCode) {',
       "    'en' => reasonCatalogEn[code],",
       "    'es' => reasonCatalogEs[code],",
       '    _ => null,',
       '  };',
       '  final entry = translated ?? reasonCatalogPt[code];',
       '  return entry == null ? null : ReasonEntry(code, entry.$1, entry.$2);',
       '}',
       '',
       'const Map<String, (String, String?)> reasonCatalogPt = {']
for code, msg, rem in pt:
    out.append(f"  '{code}': ({dart(msg)}, {dart(rem)}),")
out.append('};')
out.append('')
out.append('const Map<String, (String, String?)> reasonCatalogEn = {')
for code, _, _ in pt:
    if code in en:
        m, r = en[code]
        out.append(f"  '{code}': ({dart(m)}, {dart(r)}),")
out.append('};')
open(f'{root}/apps/packages/everydesk_catalog/lib/everydesk_catalog.dart', 'w').write('\n'.join(out) + '\n')
print('pt:', len(pt), 'en:', len([c for c,_,_ in pt if c in en]), 'sem inglês:', missing)
