/// Liens vers la fiche publique d'une vulnérabilité, pour tous les documents
/// générés (rapports, CSV, VEX). Fichier dupliqué à l'identique entre la CLI
/// (lib/vuln_links.dart) et la GUI (gui/lib/models/vuln_links.dart).
library;

/// CVE nue ou préfixée par une distribution (`DEBIAN-CVE-…`).
final _cveRe =
    RegExp(r'^(?:[A-Z]+-)?(CVE-\d{4}-\d{4,})$', caseSensitive: false);

/// Fiche NVD d'une CVE ; les autres identifiants n'y figurent pas et pointent
/// vers leur source (GitHub Advisory ou OSV). Vide si [id] est vide.
String vulnUrl(String id) {
  final t = id.trim();
  if (t.isEmpty) return '';
  final cve = _cveRe.firstMatch(t)?.group(1);
  if (cve != null) {
    return 'https://nvd.nist.gov/vuln/detail/${cve.toUpperCase()}';
  }
  final encoded = Uri.encodeComponent(t);
  return t.toUpperCase().startsWith('GHSA-')
      ? 'https://github.com/advisories/$encoded'
      : 'https://osv.dev/vulnerability/$encoded';
}

/// Lien AsciiDoc ; [label] (par défaut [id]) doit déjà être échappé.
String adocVulnLink(String id, {String? label}) {
  final url = vulnUrl(id);
  final text = (label ?? id.replaceAll('|', r'\|')).replaceAll(']', r'\]');
  return url.isEmpty ? text : '$url[$text]';
}

/// Lien Markdown.
String mdVulnLink(String id) {
  final url = vulnUrl(id);
  final text = id.replaceAll('|', r'\|');
  return url.isEmpty ? text : '[$text]($url)';
}
