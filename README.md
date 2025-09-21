# 🔍 DSGVO Scanner (Enterprise, Offline)


# On-premise, komplett offline nutzbarer PII-Scanner für DSGVO-Compliance.  
- Streamlit Web-UI + CLI  
- JSON/CSV/Art. 30 Reports  
- Basis-Rollen (admin/auditor/user) + Audit-Logs  
- Dockerfile inklusive  
- Optional: API via FastAPI (`--mode api`)  


# Was er typischerweise macht:

Daten entdecken & klassifizieren: Durchsucht Datenquellen (Datenbanken, Fileshares, Repos, E-Mails, SaaS) nach personenbezogenen Daten (PII) wie Namen, E-Mails, IBAN, Ausweis-Nr. – via Regex, Musterkataloge, NLP/ML, teils OCR für PDFs/Bilder.

Dateninventar & -landkarte: Baut ein Verzeichnis, wo welche PII liegt, warum sie verarbeitet wird, wer Zugriff hat, und wie lange sie gespeichert wird (Basis für RoPA/Verzeichnis von Verarbeitungstätigkeiten).

Risikoprüfungen: Prüft auf Fehlkonfigurationen (offene Buckets, zu breite Berechtigungen), unverschlüsselte Felder, überfällige Aufbewahrung; vergibt Risikoscores und schlägt Maßnahmen vor.

Regel-/Policy-Checks: Abgleich mit DSGVO-Anforderungen (Zweckbindung, Datenminimierung, Speicherbegrenzung), Lösch-/Anonymisierungs-Workflows, Verschlüsselungs-/Zugriffskontrollen, Drittland-/Auftragsverarbeiter-Themen.

DSAR/Betroffenenanfragen: Hilft, alle Daten zu einer Person schnell zu finden (Auskunft, Löschung, Berichtigung).

Berichte & Audits: Exportiert Compliance-Reports, Evidenzen und Audit-Trails für Prüfungen.

Kontinuierliches Monitoring: Geplante Scans, Alerts bei neuen Funden oder Policy-Verstößen, Integration in CI/CD (z. B. „kein PII im Repo“).


# Worauf man achten sollte:

False Positives (z. B. Zufallsstrings, die wie IBAN aussehen) → gute Tuning-Möglichkeiten wichtig.

Abdeckung der Datenquellen (Cloud-Buckets, DWH, SaaS, Endgeräte).

Privacy by Design: Scanner sollte selbst sparsam mit Metadaten umgehen und keine unnötigen Kopien sensibler Daten erstellen.

Nachvollziehbare Regeln: prüfbare Muster/Policies und anpassbare Klassifizierer.

## ✨ Start (ohne Docker)

python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt

# Web-UI starten
python main.py --mode web
# -> http://localhost:8501

# CLI starten
python main.py --mode cli --input data/sample_data.txt

🐳 Start mit Docker

docker build -t gdpr-scanner .
docker run -p 8501:8501 -p 8080:8080 gdpr-scanner

# Web-UI: http://localhost:8501
# API:    http://localhost:8080/health

🔐 Login (Demo)
Admin: Admin!2025
Auditor: Audit!2025
User: User!2025

    ⚠️ Wichtig: Alle Passwörter sind in config.yaml als PBKDF2-Hashes hinterlegt.
    Eigene Hashes kannst du mit app/auth.py (Funktion hash_password) erzeugen.

⚙️ Konfiguration

Alle zentralen Einstellungen in config.yaml:

    Ports: web_port, api_port

    Maskierung: mask_values: true/false

    Kontextanzeige: show_context: true/false

    Schwellwert: confidence_threshold

    Erlaubte Dateitypen: .txt, .pdf, .docx, .csv, .json

    User & Rollen: admin / auditor / user

    Audit-Logs: aktivierbar unter logs/

🧠 API (optional)

Falls du den Scanner als Service nutzen möchtest:

python main.py --mode api

Endpoints:

    GET /health → Status

    POST /scan/text → Scannt PII in übergebenem Text

Beispiel-Request:

curl -X POST http://localhost:8080/scan/text \
  -H "Content-Type: application/json" \
  -d '{"text": "Herr Max Mustermann, E-Mail: max@example.com"}'

📦 Reports

    JSON-Report → detaillierte Ergebnisse

    CSV-Export → für Excel oder Power BI

    Art. 30 DSGVO-Report → Verzeichnis der Verarbeitungstätigkeiten

Reports werden standardmäßig im Ordner reports/ gespeichert.
📁 Projektstruktur

gdpr-scanner-python-enterprise/
├── app/                # Kernlogik
│   ├── api.py          # FastAPI Endpoints
│   ├── auth.py         # Passwort-Hashing / Verification
│   ├── config.py       # Config-Loader (YAML)
│   ├── logger.py       # Loguru + Audit
│   ├── patterns.py     # Regex-Patterns für PII
│   ├── reports.py      # Report-Generator
│   ├── scanner.py      # Scanner-Logik
│   └── web_ui.py       # Streamlit Oberfläche
├── data/
│   └── sample_data.txt # Beispieldaten
├── logs/               # Audit- und Applogs
├── reports/            # Scan-Ergebnisse
├── tests/              # Unit Tests
├── config.yaml         # Enterprise-Konfiguration
├── Dockerfile          # Docker Build
├── requirements.txt    # Python-Abhängigkeiten
├── main.py             # Einstiegspunkt (CLI/Web/API)
└── README.md           # Diese Datei

⚠️ Hinweise

    Scanner basiert aktuell auf Regex-Erkennung

    Für produktive Umgebungen empfiehlt sich ML-Unterstützung (spaCy / Presidio)

    Läuft 100 % offline, kein Datentransfer nach außen

✅ Features in dieser Enterprise-Version

    🔒 Offline-Betrieb (on-premise)

    🔑 Benutzerrollen: admin, auditor, user

    🧾 Audit-Logs (logs/audit.log)

    🖥️ Web-UI (Streamlit) + CLI

    🐳 Docker-Deployment

    📊 JSON/CSV/Art. 30 Reports

🚀 Roadmap

    🧠 ML-Erkennung via spaCy / Presidio

    🔐 Verschlüsselte Reports (AES/RSA)

    📡 LDAP/AD Integration für Enterprise-SSO

    🕵️ DSFA-Check für Hochrisikoverarbeitung

⚠️ Rechtlicher Hinweis

Dieses Tool dient als technische Unterstützung für Datenschutz und Compliance.
Es ersetzt keine rechtliche Beratung und muss in produktiven Umgebungen durch zusätzliche organisatorische Maßnahmen ergänzt werden.