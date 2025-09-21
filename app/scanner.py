import re, json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any
from .patterns import PIIPatterns
from .config import Settings
from .logger import audit

class GDPRScanner:
    def __init__(self, settings: Settings = None):
        self.settings = settings
        overrides = getattr(settings, 'patterns_overrides', {}) if settings else {}
        self.patterns = PIIPatterns(overrides=overrides)

    def scan_file(self, file_path: Path) -> List[Dict[str, Any]]:
        try:
            content = self._read_file(file_path)
            if not content:
                return []
            findings = self._scan_content(content, str(file_path))
            audit('scan_file', source=str(file_path), findings=len(findings))
            return findings
        except Exception as e:
            audit('scan_file_error', source=str(file_path), error=str(e))
            return []

    def scan_text(self, text: str, source_name: str = "text_input") -> List[Dict[str, Any]]:
        findings = self._scan_content(text, source_name)
        audit('scan_text', source=source_name, findings=len(findings))
        return findings

    def _read_file(self, file_path: Path) -> str:
        file_ext = file_path.suffix.lower()
        if file_ext in ['.txt', '.csv', '.log']:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read()
        elif file_ext == '.json':
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                return json.dumps(data, indent=2, ensure_ascii=False)
        elif file_ext == '.docx':
            try:
                from docx import Document
                doc = Document(file_path)
                return '\n'.join([para.text for para in doc.paragraphs])
            except ImportError:
                return ""
        elif file_ext == '.pdf':
            try:
                import PyPDF2
                with open(file_path, 'rb') as f:
                    reader = PyPDF2.PdfReader(f)
                    text = ""
                    for page in reader.pages:
                        text += page.extract_text() or ""
                    return text
            except ImportError:
                return ""
        else:
            return ""

    def _scan_content(self, content: str, source_name: str) -> List[Dict[str, Any]]:
        findings = []
        for pattern_name, pattern_config in self.patterns.get_all_patterns().items():
            matches = re.finditer(pattern_config['pattern'], content, re.IGNORECASE)
            for match in matches:
                raw = match.group()
                finding = {
                    'id': f"{pattern_name}_{hash(raw)}_{len(findings)}",
                    'timestamp': datetime.now().isoformat(),
                    'source': source_name,
                    'type': pattern_config['type'],
                    'value': raw,
                    'masked_value': self._mask_value(raw, pattern_name),
                    'risk_level': pattern_config['risk'],
                    'confidence': pattern_config.get('confidence', 0.8),
                    'position': {'start': match.start(), 'end': match.end()},
                    'context': self._get_context(content, match.start(), match.end()),
                    'gdpr_article': pattern_config.get('gdpr_article', 'Art. 4 Nr. 1'),
                    'recommendation': pattern_config['recommendation'],
                    'retention_hint': pattern_config.get('retention_hint', 'Prüfung erforderlich')
                }
                findings.append(finding)
        return findings

    def _mask_value(self, value: str, pattern_type: str) -> str:
        if pattern_type == 'email':
            parts = value.split('@')
            if len(parts) == 2:
                return f"{parts[0][:2]}***@{parts[1]}"
        elif pattern_type in ['iban', 'credit_card']:
            return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"
        elif pattern_type == 'phone_de':
            return f"{value[:3]}***{value[-3:]}"
        elif pattern_type == 'name_formal':
            parts = value.split()
            if len(parts) >= 2:
                return f"{parts[0]} {parts[1][0]}***"
        return f"{value[:2]}{'*' * max(0, len(value) - 4)}{value[-2:]}" if len(value) > 4 else '*' * len(value)

    def _get_context(self, content: str, start: int, end: int, context_size: int = 50) -> str:
        s = max(0, start - context_size)
        e = min(len(content), end + context_size)
        import re as _re
        ctx = content[s:e]
        ctx = _re.sub(r'\s+', ' ', ctx).strip()
        return ctx
