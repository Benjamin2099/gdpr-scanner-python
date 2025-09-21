import streamlit as st
import pandas as pd
import json, os
from pathlib import Path
import tempfile
from app.scanner import GDPRScanner
from app.reports import ReportGenerator
from app.config import load_config
from app.auth import verify_password
from app.logger import audit


def main():
    cfg_path = os.environ.get('GDPR_CONFIG_PATH', 'config.yaml')
    settings = load_config(cfg_path)
    st.set_page_config(page_title=settings.app.title, page_icon='🔍', layout='wide')
    st.title(settings.app.title)

    # --- Auth (very lightweight for on-prem) ---
    if 'auth' not in st.session_state:
        st.session_state['auth'] = {'user': None, 'role': None, 'ok': False}

    if not st.session_state['auth']['ok']:
        with st.sidebar:
            st.subheader('🔐 Anmeldung')
            user = st.text_input('Benutzername')
            pwd = st.text_input('Passwort', type='password')
            if st.button('Login', type='primary'):
                for u in settings.security.users:
                    if u.username == user and verify_password(u.password_hash, pwd):
                        st.session_state['auth'] = {'user': u.username, 'role': u.role, 'ok': True}
                        audit('login_success', user=u.username, role=u.role)
                        st.experimental_rerun()
                st.error('Login fehlgeschlagen')
                audit('login_failed', user=user)
        st.stop()

    user = st.session_state['auth']['user']
    role = st.session_state['auth']['role']
    st.sidebar.success(f'Eingeloggt als {user} ({role})')
    if st.sidebar.button('Logout'):
        st.session_state['auth'] = {'user': None, 'role': None, 'ok': False}
        st.experimental_rerun()

    # --- Einstellungen ---
    with st.sidebar:
        st.header('⚙️ Einstellungen')
        scan_mode = st.radio('Scan-Modus:', ['Datei-Upload', 'Text eingeben'])
        confidence_threshold = st.slider('Konfidenz-Schwellwert:', 0.5, 1.0, float(settings.app.confidence_threshold), 0.1)
        show_context = st.checkbox('Kontext anzeigen', value=bool(settings.app.show_context))
        mask_values = st.checkbox('Werte maskieren', value=bool(settings.app.mask_values))

    scanner = GDPRScanner(settings=settings)
    report_gen = ReportGenerator()

    if scan_mode == 'Datei-Upload':
        uploaded_files = st.file_uploader('Dateien auswählen:', accept_multiple_files=True, type=settings.app.allow_file_types)
        if uploaded_files and st.button('🔍 PII-Scan starten', type='primary'):
            run_uploaded_scan(uploaded_files, scanner, report_gen, confidence_threshold, show_context, mask_values, user)
    else:
        text_input = st.text_area('Text eingeben:', height=200, placeholder='Herr Max Mustermann\nE-Mail: max@example.com ...')
        if text_input.strip() and st.button('🔍 Text scannen', type='primary'):
            run_text_scan(text_input, scanner, report_gen, confidence_threshold, show_context, mask_values, user)

    st.markdown('---')
    with st.expander('📋 DSGVO-Compliance Hinweise'):
        st.markdown('''
        **Wichtige Hinweise:**
        - **Art. 4 Nr. 1 DSGVO**: Personenbezogene Daten
        - **Art. 5 DSGVO**: Grundsätze (Zweckbindung, Datenminimierung)
        - **Art. 32 DSGVO**: TOMs
        - **Art. 35 DSGVO**: DSFA bei hohem Risiko
        ''')

def run_uploaded_scan(uploaded_files, scanner, report_gen, confidence_threshold, show_context, mask_values, user):
    all_findings, file_names = [], []
    progress_bar = st.progress(0)
    status_text = st.empty()

    for i, uploaded_file in enumerate(uploaded_files):
        status_text.text(f"Scanne: {uploaded_file.name}")
        suffix = '.' + uploaded_file.name.split('.')[-1]
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp_file:
            tmp_file.write(uploaded_file.read())
            tmp_path = Path(tmp_file.name)
        findings = scanner.scan_file(tmp_path)
        filtered = [f for f in findings if f['confidence'] >= confidence_threshold]
        all_findings.extend(filtered)
        file_names.append(uploaded_file.name)
        tmp_path.unlink(missing_ok=True)
        progress_bar.progress((i + 1) / len(uploaded_files))

    status_text.text("✅ Scan abgeschlossen!")
    audit('scan_completed', user=user, total_findings=len(all_findings))
    display_results(all_findings, file_names, report_gen, show_context, mask_values)

def run_text_scan(text, scanner, report_gen, confidence_threshold, show_context, mask_values, user):
    findings = scanner.scan_text(text, "text_input")
    filtered = [f for f in findings if f['confidence'] >= confidence_threshold]
    audit('scan_completed', user=user, total_findings=len(filtered))
    display_results(filtered, ["text_input"], report_gen, show_context, mask_values)

def display_results(findings, file_names, report_gen, show_context, mask_values):
    if not findings:
        st.info('✅ Keine PII-Daten gefunden!')
        return

    risk_stats = report_gen.get_risk_statistics(findings)
    col1, col2, col3, col4 = st.columns(4)
    col1.metric('📄 Dateien', len(file_names))
    col2.metric('🔍 Gesamt Funde', len(findings))
    col3.metric('🔴 Hoch-Risiko', risk_stats.get('high', 0))
    col4.metric('🟡 Mittel-Risiko', risk_stats.get('medium', 0))

    if findings:
        risk_df = pd.DataFrame([risk_stats]).T
        risk_df.columns = ['Anzahl']
        risk_df.index.name = 'Risiko-Level'
        st.subheader('📊 Risiko-Verteilung')
        st.bar_chart(risk_df)

    st.subheader('🔍 Gefundene PII-Daten')
    for finding in findings:
        risk_color = {'high': '🔴', 'medium': '🟡', 'low': '🟢'}.get(finding['risk_level'], '⚪')
        display_value = finding['masked_value'] if mask_values else finding['value']
        with st.expander(f"{risk_color} {finding['type']} – {display_value} (Konfidenz: {finding['confidence']:.1%})"):
            col1, col2 = st.columns(2)
            with col1:
                st.write(f"**Quelle:** {finding['source']}")
                st.write(f"**Typ:** {finding['type']}")
                st.write(f"**Risiko:** {finding['risk_level'].upper()}")
                st.write(f"**DSGVO-Artikel:** {finding['gdpr_article']}")
                st.write(f"**Wert:** `{display_value}`")
            with col2:
                st.write('**💡 Empfehlung:**')
                st.info(finding['recommendation'])
                if finding.get('retention_hint'):
                    st.write(f"**⏰ Aufbewahrung:** {finding['retention_hint']}")
                if show_context and finding.get('context'):
                    st.write('**📝 Kontext:**')
                    st.code(finding['context'], language='text')

    st.subheader('📥 Reports herunterladen')
    col1, col2, col3 = st.columns(3)
    json_report = generate_json_download(findings, file_names, report_gen)
    col1.download_button('📄 JSON Report', data=json_report, file_name=f"gdpr_scan_{pd.Timestamp.now().strftime('%Y%m%d_%H%M%S')}.json", mime='application/json')
    if findings:
        csv_data = generate_csv_download(findings)
        col2.download_button('📊 CSV Export', data=csv_data, file_name=f"gdpr_findings_{pd.Timestamp.now().strftime('%Y%m%d_%H%M%S')}.csv", mime='text/csv')
    art30_report = generate_art30_download(findings, report_gen)
    col3.download_button('📋 Art. 30 DSGVO', data=art30_report, file_name=f"art30_verzeichnis_{pd.Timestamp.now().strftime('%Y%m%d_%H%M%S')}.json", mime='application/json')

def generate_json_download(findings, file_names, report_gen):
    risk_stats = report_gen.get_risk_statistics(findings)
    report = {
        'meta': {'scan_timestamp': pd.Timestamp.now().isoformat(), 'scanner_version': '1.1.0-enterprise', 'gdpr_compliance': True},
        'summary': {'total_files_scanned': len(file_names), 'total_findings': len(findings), 'risk_distribution': risk_stats},
        'files_scanned': file_names,
        'findings': findings,
        'recommendations': report_gen._generate_recommendations(findings)
    }
    return json.dumps(report, indent=2, ensure_ascii=False)

def generate_csv_download(findings):
    df_data = []
    for f in findings:
        df_data.append({
            'Timestamp': f['timestamp'],
            'Source': f['source'],
            'PII_Type': f['type'],
            'Risk_Level': f['risk_level'],
            'Confidence': f['confidence'],
            'Masked_Value': f['masked_value'],
            'GDPR_Article': f['gdpr_article'],
            'Recommendation': f['recommendation'],
            'Context': (f.get('context', '')[:200]) if f.get('context') else ''
        })
    df = pd.DataFrame(df_data)
    return df.to_csv(index=False, encoding='utf-8-sig')

def generate_art30_download(findings, report_gen):
    data_categories = {}
    for finding in findings:
        t = finding['type']
        if t not in data_categories:
            data_categories[t] = {'count': 0, 'risk_level': finding['risk_level'], 'gdpr_article': finding['gdpr_article']}
        data_categories[t]['count'] += 1
    art30_report = {
        'verzeichnis_der_verarbeitungstaetigkeiten': {
            'erstellt_am': pd.Timestamp.now().isoformat(),
            'verantwortlicher': '[Zu ergänzen]',
            'datenschutzbeauftragter': '[Zu ergänzen]',
            'verarbeitungen': [
                {
                    'name': f"Verarbeitung von {cat}",
                    'zweck': '[Zu spezifizieren]',
                    'kategorien_personenbezogener_daten': [cat],
                    'betroffene_datensaetze': info['count'],
                    'risikobewertung': info['risk_level'],
                    'rechtsgrundlage': info['gdpr_article'],
                    'loeschfrist': '[Zu definieren]',
                    'sicherheitsmassnahmen': 'Gem. Art. 32 DSGVO'
                } for cat, info in data_categories.items()
            ]
        }
    }
    return json.dumps(art30_report, indent=2, ensure_ascii=False)

if __name__ == "__main__":
    main()
