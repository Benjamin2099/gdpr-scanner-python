import re

class PIIPatterns:
    def __init__(self, overrides=None):
        self.patterns = {
            'email': {
                'pattern': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',
                'type': 'E-Mail-Adresse',
                'risk': 'medium',
                'confidence': 0.9,
                'gdpr_article': 'Art. 4 Nr. 1 DSGVO',
                'recommendation': 'Zweckbindung und Aufbewahrungsfrist gem. Art. 5 DSGVO prüfen',
                'retention_hint': 'Löschung nach Zweckerfüllung',
                'enabled': True
            },
            'phone_de': {
                'pattern': r'(?:\+49|0)[1-9]\d{1,4}[\s\-/]?\d{3,}',
                'type': 'Deutsche Telefonnummer',
                'risk': 'medium',
                'confidence': 0.85,
                'gdpr_article': 'Art. 6 DSGVO',
                'recommendation': 'Einwilligung dokumentieren oder berechtigtes Interesse nachweisen',
                'retention_hint': '3 Jahre nach letztem Kontakt',
                'enabled': True
            },
            'iban': {
                'pattern': r'\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}([A-Z0-9]?){0,16}\b',
                'type': 'IBAN',
                'risk': 'high',
                'confidence': 0.95,
                'gdpr_article': 'Art. 9 DSGVO (besondere Kategorien)',
                'recommendation': 'Sofortige Prüfung der Notwendigkeit - ggf. Löschung erforderlich',
                'retention_hint': 'Nur bei vertraglicher Notwendigkeit',
                'enabled': True
            },
            'german_id': {
                'pattern': r'\b\d{10}[0-9X]\b',
                'type': 'Deutsche Personalausweisnummer',
                'risk': 'high',
                'confidence': 0.8,
                'gdpr_article': 'Art. 6 Abs. 1 lit. c DSGVO',
                'recommendation': 'Rechtliche Grundlage prüfen - nur bei behördlicher Anforderung',
                'retention_hint': 'Sofortige Löschung nach Zweckerfüllung',
                'enabled': True
            },
            'name_formal': {
                'pattern': r'\b(?:Herr|Frau|Hr\.|Fr\.|Mr\.|Mrs\.|Ms\.)\s+[A-ZÄÖÜ][a-zäöüß]+\s+[A-ZÄÖÜ][a-zäöüß]+',
                'type': 'Formeller Personenname',
                'risk': 'high',
                'confidence': 0.9,
                'gdpr_article': 'Art. 15-22 DSGVO',
                'recommendation': 'Betroffenenrechte sicherstellen (Auskunft, Löschung, Berichtigung)',
                'retention_hint': 'Aufbewahrungsfrist beachten',
                'enabled': True
            },
            'address_de': {
                'pattern': r'\b\d{5}\s+[A-ZÄÖÜ][a-zäöüß\s]+(?:straße|str\.|platz|weg|gasse|allee|ring)',
                'type': 'Deutsche Adresse',
                'risk': 'medium',
                'confidence': 0.8,
                'gdpr_article': 'Art. 35 DSGVO',
                'recommendation': 'Datenschutz-Folgenabschätzung bei umfangreicher Verarbeitung',
                'retention_hint': 'Geografische Anonymisierung erwägen',
                'enabled': True
            },
            'birthdate': {
                'pattern': r'\b(?:0[1-9]|[12][0-9]|3[01])\.(?:0[1-9]|1[0-2])\.(?:19|20)\d{2}\b',
                'type': 'Geburtsdatum',
                'risk': 'high',
                'confidence': 0.85,
                'gdpr_article': 'Art. 9 DSGVO (besondere Kategorien)',
                'recommendation': 'Besondere Schutzmaßnahmen erforderlich',
                'retention_hint': 'Minimale Aufbewahrung',
                'enabled': True
            },
            'health_keywords': {
                'pattern': r'\b(?:Diagnose|Patient|Behandlung|Medikament|Therapie|Krankheit|Symptom|Befund)\b',
                'type': 'Gesundheitsdaten-Indikator',
                'risk': 'high',
                'confidence': 0.7,
                'gdpr_article': 'Art. 9 DSGVO (besondere Kategorien)',
                'recommendation': 'Strenge Zugriffskontrolle und Verschlüsselung erforderlich',
                'retention_hint': '10 Jahre nach Behandlungsende',
                'enabled': True
            },
            'ip_address': {
                'pattern': r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
                'type': 'IP-Adresse',
                'risk': 'medium',
                'confidence': 0.9,
                'gdpr_article': 'Art. 4 Nr. 1 DSGVO',
                'recommendation': 'Anonymisierung oder Pseudonymisierung implementieren',
                'retention_hint': '6 Monate für Sicherheitszwecke',
                'enabled': True
            }
        }
        overrides = overrides or {}
        # apply overrides
        for key, ov in overrides.items():
            if key in self.patterns:
                self.patterns[key].update(ov)

    def get_all_patterns(self):
        return {k: v for k, v in self.patterns.items() if self.patterns[k].get('enabled', True)}

    def get_pattern(self, name: str):
        return self.patterns.get(name)

    def add_custom_pattern(self, name: str, pattern_config: dict):
        self.patterns[name] = pattern_config

    def get_high_risk_patterns(self):
        return {k: v for k, v in self.patterns.items() if v['risk'] == 'high' and v.get('enabled', True)}
