#!/usr/bin/env python3
import argparse, sys, os
from pathlib import Path
from app.scanner import GDPRScanner
from app.reports import ReportGenerator
from app.config import load_config, Settings
from app.logger import init_logging
from app.api import run_api

def main():
    parser = argparse.ArgumentParser(description='DSGVO PII Scanner (Enterprise)')
    parser.add_argument('--mode', choices=['cli', 'web', 'api'], default='web',
                       help='cli = Kommandozeile, web = Streamlit UI, api = FastAPI service')
    parser.add_argument('--input', type=str, help='Eingabedatei oder -ordner')
    parser.add_argument('--output', type=str, default='reports/', help='Ausgabeordner')
    parser.add_argument('--config', type=str, default='config.yaml', help='Pfad zur config.yaml')
    args = parser.parse_args()

    settings: Settings = load_config(args.config)
    logger = init_logging(settings)

    if args.mode == 'cli':
        run_cli_mode(args, settings)
    elif args.mode == 'api':
        run_api(settings)  # blocks
    else:
        run_web_mode(settings)

def run_cli_mode(args, settings):
    from datetime import datetime
    print("🔍 DSGVO Scanner (CLI) startet...")
    if not args.input:
        print("❌ Fehler: --input ist erforderlich im CLI-Modus")
        sys.exit(1)

    scanner = GDPRScanner(settings=settings)
    report_gen = ReportGenerator()
    input_path = Path(args.input)
    output_path = Path(args.output)
    output_path.mkdir(parents=True, exist_ok=True)

    if input_path.is_file():
        results = scanner.scan_file(input_path)
        report_file = output_path / f"scan_report_{input_path.stem}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        report_gen.generate_json_report(results, [str(input_path)], report_file)
        print(f"📊 Bericht erstellt: {report_file}")
    elif input_path.is_dir():
        file_paths = []
        all_results = []
        for file_path in input_path.rglob('*'):
            if file_path.is_file() and file_path.suffix.lower().lstrip('.') in settings.app.allow_file_types:
                findings = scanner.scan_file(file_path)
                all_results.extend(findings)
                file_paths.append(str(file_path))
                print(f"📄 {file_path.name}: {len(findings)} Funde")
        report_file = output_path / f"bulk_scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        report_gen.generate_json_report(all_results, file_paths, report_file)
        print(f"📊 Gesamtbericht: {report_file}")
    else:
        print(f"❌ Pfad nicht gefunden: {input_path}")

def run_web_mode(settings):
    print("🌐 Starte Web-Interface...")
    print(f"📍 Öffne: http://localhost:{settings.app.web_port}")
    import subprocess, sys
    env = os.environ.copy()
    env['GDPR_CONFIG_PATH'] = settings.config_path
    subprocess.run([sys.executable, "-m", "streamlit", "run", "app/web_ui.py", "--server.port", str(settings.app.web_port)], env=env)

if __name__ == '__main__':
    main()
