from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Dict, Any
import os, yaml

@dataclass
class AppConfig:
    title: str = "DSGVO Scanner (Enterprise)"
    listen_host: str = "0.0.0.0"
    web_port: int = 8501
    api_port: int = 8080
    mask_values: bool = True
    show_context: bool = True
    confidence_threshold: float = 0.8
    allow_file_types: List[str] = None
    reports_dir: str = "reports"
    logs_dir: str = "logs"

@dataclass
class UserEntry:
    username: str
    role: str
    password_hash: str

@dataclass
class SecurityConfig:
    users: List[UserEntry]

@dataclass
class AuditConfig:
    enabled: bool = True
    file: str = "logs/audit.log"
    rotate: bool = True
    retention: str = "14 days"

@dataclass
class Settings:
    app: AppConfig
    security: SecurityConfig
    audit: AuditConfig
    patterns_overrides: Dict[str, Any]
    config_path: str

def _load_yaml(path: Path) -> dict:
    with open(path, 'r', encoding='utf-8') as f:
        return yaml.safe_load(f) or {}

def load_config(path: str = "config.yaml") -> Settings:
    path = Path(path)
    data = _load_yaml(path)
    app = data.get('app', {})
    sec = data.get('security', {})
    audit = data.get('audit', {})
    patt = data.get('patterns', {}).get('overrides', {})

    appcfg = AppConfig(
        title=app.get('title', "DSGVO Scanner (Enterprise)"),
        listen_host=app.get('listen_host', "0.0.0.0"),
        web_port=int(app.get('web_port', 8501)),
        api_port=int(app.get('api_port', 8080)),
        mask_values=bool(app.get('mask_values', True)),
        show_context=bool(app.get('show_context', True)),
        confidence_threshold=float(app.get('confidence_threshold', 0.8)),
        allow_file_types=app.get('allow_file_types', ["txt","csv","json","docx","pdf"]),
        reports_dir=app.get('reports_dir', "reports"),
        logs_dir=app.get('logs_dir', "logs"),
    )

    users = []
    for u in sec.get('users', []):
        users.append(UserEntry(username=u['username'], role=u['role'], password_hash=u['password_hash']))
    seccfg = SecurityConfig(users=users)
    auditcfg = AuditConfig(
        enabled=audit.get('enabled', True),
        file=audit.get('file', "logs/audit.log"),
        rotate=audit.get('rotate', True),
        retention=audit.get('retention', "14 days")
    )
    return Settings(app=appcfg, security=seccfg, audit=auditcfg, patterns_overrides=patt, config_path=str(path))
