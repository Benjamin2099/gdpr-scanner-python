import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any
import pandas as pd

class ReportGenerator:
    def __init__(self):
        self.report_timestamp = datetime.now()

    def generate_json_report(self, findings: List[Dict[str, Any]], source_files: List[str], output_path: Path) -> None:
        risk_stats = self.get_risk_statistics(findings)
        report = {
            'meta': {
                'scan_timestamp': self.report_timestamp.isoformat(),
                'scanner_version': '1.1.0-enterprise',
                'gdpr_compliance': True
            },
            'summary': {
                'total_files_scanned': len(source_files),
                'total_findings': len(findings),
                'risk_distribution': risk_stats,
                'highest_risk_level': self._get_highest_risk(findings)
            },
            'files_scanned': source_files,
            'findings': findings,
            'recommendations': self._generate_recommendations(findings),
            'compliance_notes': self._generate_compliance_notes(findings)
        }
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

    def generate_csv_report(self, findings: List[Dict[str, Any]], output_path: Path) -> None:
        if not findings:
            return
        df_data = []
        for finding in findings:
            row = {
                'Zeitstempel': finding['timestamp'],
                'Quelle': finding['source'],
                'PII-Typ': finding['type'],
                'Risiko': finding['risk_level'],
                'Konfidenz': finding['confidence'],
                'Maskierter_Wert': finding['masked_value'],
                'DSGVO_Artikel': finding['gdpr_article'],
                'Empfehlung': finding['recommendation'],
                'Aufbewahrungshinweis': finding.get('retention_hint', ''),
                'Kontext': (finding.get('context', '')[:100] + '...') if finding.get('context') else ''
            }
            df_data.append(row)
        df = pd.DataFrame(df_data)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(output_path, index=False, encoding='utf-8-sig')

    def generate_dsgvo_article30_report(self, findings: List[Dict[str, Any]], output_path: Path) -> None:
        data_categories = {}
        for finding in findings:
            pii_type = finding['type']
            if pii_type not in data_categories:
                data_categories[pii_type] = {
                    'count': 0,
                    'sources': set(),
                    'risk_level': finding['risk_level'],
                    'gdpr_article': finding['gdpr_article'],
                    'retention_hint': finding.get('retention_hint', '')
                }
            data_categories[pii_type]['count'] += 1
            data_categories[pii_type]['sources'].add(finding['source'])

        art30_report = {
            'verzeichnis_der_verarbeitungstaetigkeiten': {
                'erstellt_am': self.report_timestamp.isoformat(),
                'verantwortlicher': 'Zu ergänzen',
                'kontaktdaten_datenschutzbeauftragter': 'Zu ergänzen',
                'verarbeitungen': []
            }
        }
        for category, info in data_categories.items():
            verarbeitung = {
                'name_der_verarbeitung': f"Verarbeitung von {category}",
                'zweck_der_verarbeitung': 'Zu spezifizieren',
                'kategorien_betroffener_personen': self._get_affected_persons(category),
                'kategorien_personenbezogener_daten': [category],
                'empfaenger_kategorien': 'Zu spezifizieren',
                'drittlanduebermittlungen': 'Keine',
                'loeschfristen': info['retention_hint'],
                'technische_und_organisatorische_massnahmen': 'Gem. Art. 32 DSGVO',
                'anzahl_betroffene_datensaetze': info['count'],
                'quellen': list(info['sources']),
                'risikobewertung': info['risk_level']
            }
            art30_report['verzeichnis_der_verarbeitungstaetigkeiten']['verarbeitungen'].append(verarbeitung)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(art30_report, f, indent=2, ensure_ascii=False)

    def get_risk_statistics(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        stats = {'high': 0, 'medium': 0, 'low': 0}
        for finding in findings:
            risk = finding.get('risk_level', 'low')
            stats[risk] = stats.get(risk, 0) + 1
        return stats

    def _get_highest_risk(self, findings: List[Dict[str, Any]]) -> str:
        risk_priority = {'high': 3, 'medium': 2, 'low': 1}
        max_risk, max_priority = 'low', 0
        for finding in findings:
            risk = finding.get('risk_level', 'low')
            priority = risk_priority.get(risk, 1)
            if priority > max_priority:
                max_priority = priority
                max_risk = risk
        return max_risk

    def _generate_recommendations(self, findings: List[Dict[str, Any]]) -> List[str]:
        recommendations = []
        risk_stats = self.get_risk_statistics(findings)
        if risk_stats['high'] > 0:
            recommendations.append(f"🔴 SOFORTIGE AKTION: {risk_stats['high']} kritische PII-Funde – Rechtsgrundlage (Art. 6 DSGVO) prüfen.")
        if risk_stats['medium'] > 10:
            recommendations.append("🟡 MITTELFRISTIG: Einführung eines DLP-Systems empfohlen.")
        if len(findings) > 50:
            recommendations.append("📊 PROZESS: Datenschutz-Folgenabschätzung (Art. 35 DSGVO) durchführen.")
        recommendations.extend([
            "📋 Art. 30: Verarbeitungsverzeichnis aktualisieren.",
            "🔒 Art. 32: Techn.-organisatorische Maßnahmen überprüfen.",
            "👥 Art. 13/14: Informationspflichten sicherstellen.",
            "⏰ Art. 17: Löschkonzept dokumentieren."
        ])
        return recommendations

    def _generate_compliance_notes(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        return {
            'dsgvo_artikel_mapping': {
                'art_4_nr_1': 'Personenbezogene Daten identifiziert',
                'art_5': 'Grundsätze der Datenverarbeitung prüfen',
                'art_6': 'Rechtsgrundlagen dokumentieren',
                'art_9': 'Besondere Kategorien erkannt – erhöhte Schutzmaßnahmen',
                'art_32': 'Technische Sicherheitsmaßnahmen implementieren'
            },
            'empfohlene_massnahmen': [
                'Zugriffskontrolle implementieren',
                'Daten verschlüsseln (in transit & at rest)',
                'Audit-Logs aktivieren',
                'Regelmäßige Sicherheitsschulungen',
                'Incident Response Plan erstellen'
            ],
            'naechste_schritte': [
                '1. Sicherung kritischer Funde',
                '2. Rechtsgrundlagen dokumentieren',
                '3. Betroffene informieren (falls erforderlich)',
                '4. Löschkonzept implementieren',
                '5. Regelmäßige Wiederholung des Scans'
            ]
        }

    def _get_affected_persons(self, pii_type: str):
        mapping = {
            'E-Mail-Adresse': ['Kunden', 'Mitarbeiter', 'Interessenten'],
            'Deutsche Telefonnummer': ['Kunden', 'Lieferanten', 'Mitarbeiter'],
            'IBAN': ['Kunden', 'Lieferanten'],
            'Formeller Personenname': ['Kunden', 'Mitarbeiter', 'Geschäftspartner'],
            'Deutsche Adresse': ['Kunden', 'Lieferanten'],
            'Geburtsdatum': ['Mitarbeiter', 'Kunden'],
            'Gesundheitsdaten-Indikator': ['Patienten', 'Mitarbeiter'],
            'IP-Adresse': ['Website-Besucher', 'System-Nutzer']
        }
        return mapping.get(pii_type, ['Zu spezifizieren'])
