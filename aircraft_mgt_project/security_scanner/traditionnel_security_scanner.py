"""
traditional_security_scanner.py
Scanner statique traditionnel (Bandit + Safety + patterns + AST)
100% compatible 2025 – sans dépendances mortes
"""

import re
import ast
import json
import logging
import subprocess
from pathlib import Path
from typing import List, Dict, Any
from datetime import datetime

# Pour Safety
try:
    from safety.safety import get_safety_version, check as safety_check # type: ignore
    SAFETY_AVAILABLE = True
except Exception:
    SAFETY_AVAILABLE = False

logger = logging.getLogger(__name__)

# Patterns regex (tu peux les déplacer dans config.py si tu veux)
VULNERABILITY_PATTERNS = {
    "sql_injection": [r'\.raw\(', r'execute\(', r'cursor\.execute\('],
    "xss": [r'mark_safe\(', r'\|safe\b'],
    "csrf_exempt": [r'@csrf_exempt'],
    "hardcoded_secret": [
        r'(password|secret|api[_-]?key|token|private[_-]?key)\s*[:=]\s*[\'"][^\'\"]{4,}',
        r'AWS_SECRET_ACCESS_KEY',
        r'ghp_[a-zA-Z0-9]{36}',
        r'AKIA[0-9A-Z]{16}',
    ],
    "insecure_deserialization": [r'pickle\.loads?\(', r'yaml\.load\(', r'eval\('],
    "debug_true": [r'DEBUG\s*=\s*True'],
    "secret_key_hardcoded": [r"SECRET_KEY\s*=\s*['\"][^'\"]{30,}"],
}

# Niveaux de sévérité
SEVERITY_LEVELS = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

class TraditionalScanner:
    def __init__(self, project_path: str):
        self.project_path = Path(project_path).resolve()
        self.vulnerabilities: List[Dict[str, Any]] = []
        self.stats = {
            "files_scanned": 0,
            "vulnerabilities_found": 0,
            "critical": 0, "high": 0, "medium": 0, "low": 0,
            "by_tool": {"bandit": 0, "safety": 0, "custom": 0}
        }

    def scan_project(self) -> Dict[str, Any]:
        logger.info(f"Starting traditional scan on {self.project_path}")
        start_time = datetime.now()

        # 1. Scan Bandit
        self._run_bandit()

        # 2. Scan Safety (dépendances)
        self._run_safety()

        # 3. Scan custom (patterns + AST + settings)
        self._scan_custom()

        duration = (datetime.now() - start_time).total_seconds()

        logger.info(f"Traditional scan completed in {duration:.2f}s")
        logger.info(f"Found {self.stats['vulnerabilities_found']} vulnerabilities")

        return {
            "scanner": "traditional",
            "timestamp": datetime.now().isoformat(),
            "duration_seconds": round(duration, 2),
            "project_path": str(self.project_path),
            "statistics": self.stats,
            "vulnerabilities": self.vulnerabilities,
        }

    def _run_bandit(self):
        """Lance Bandit sur tout le projet"""
        try:
            result = subprocess.run(
                ["bandit", "-r", str(self.project_path), "-f", "json"],
                capture_output=True, text=True, check=False
            )
            if result.returncode in (0, 1) and result.stdout.strip():
                data = json.loads(result.stdout)
                for issue in data.get("results", []):
                    self._add_vulnerability(
                        file_path=issue["filename"],
                        line_number=issue["line_number"],
                        vulnerability_type=issue["issue_text"].split(":")[0].strip(),
                        code_snippet=issue["code"].strip(),
                        severity=issue["issue_severity"].upper(),
                        description=issue["issue_text"],
                        remediation="See Bandit documentation",
                        source="bandit"
                    )
                    self.stats["by_tool"]["bandit"] += 1
        except Exception as e:
            logger.error(f"Bandit failed: {e}")

    def _run_safety(self):
        """Lance Safety sur requirements.txt"""
        if not SAFETY_AVAILABLE:
            logger.warning("Safety not available – skipping dependency scan")
            return

        req_file = self.project_path / "requirements.txt"
        if not req_file.exists():
            logger.warning("requirements.txt not found – skipping Safety scan")
            return

        try:
            from safety.formatter import SafetyFormatter # type: ignore
            result = safety_check(requirements_files=[str(req_file)], ignore_unpinned=False)
            report = SafetyFormatter("json").render_report(result)

            if report.strip():
                data = json.loads(report)
                for vuln in data.get("vulnerabilities", []):
                    self._add_vulnerability(
                        file_path=str(req_file),
                        line_number=0,
                        vulnerability_type=f"vulnerable_dependency:{vuln['package_name']}",
                        code_snippet=f"{vuln['package_name']} {vuln['vulnerable_spec']}",
                        severity=vuln["severity"].upper() if vuln.get("severity") else "HIGH",
                        description=f"Vulnerable package: {vuln['advisory'][:150]}...",
                        remediation=f"Update {vuln['package_name']} to >= {vuln['fixed_in'] or 'latest'}",
                        source="safety"
                    )
                    self.stats["by_tool"]["safety"] += 1
        except Exception as e:
            logger.error(f"Safety scan failed: {e}")

    def _scan_custom(self):
        """Scan personnalisé : patterns, AST, settings"""
        for file_path in self._get_python_files():
            try:
                content = file_path.read_text(encoding="utf-8")
                self.stats["files_scanned"] += 1
                self._check_patterns(file_path, content)
                self._check_ast(file_path, content)
            except Exception as e:
                logger.error(f"Failed to read {file_path}: {e}")

        self._check_django_settings()

    def _get_python_files(self) -> List[Path]:
        return list(self.project_path.rglob("*.py"))

    def _check_patterns(self, file_path: Path, content: str):
        lines = content.splitlines()
        for vuln_type, patterns in VULNERABILITY_PATTERNS.items():
            for line_num, line in enumerate(lines, 1):
                if any(re.search(p, line, re.IGNORECASE) for p in patterns):
                    self._add_vulnerability(
                        file_path=str(file_path),
                        line_number=line_num,
                        vulnerability_type=vuln_type.replace("_", " ").title(),
                        code_snippet=line.strip(),
                        severity=self._get_severity(vuln_type),
                        description=self._get_description(vuln_type),
                        remediation=self._get_remediation(vuln_type),
                        source="custom_patterns"
                    )
                    self.stats["by_tool"]["custom"] += 1

    def _check_ast(self, file_path: Path, content: str):
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        if node.func.id in ("eval", "exec"):
                            self._add_vulnerability(
                                file_path=str(file_path),
                                line_number=node.lineno,
                                vulnerability_type="Code Execution Risk",
                                code_snippet=f"{node.func.id}(...)",
                                severity="CRITICAL",
                                description=f"Use of {node.func.id}() allows arbitrary code execution",
                                remediation="Never use eval/exec on untrusted input",
                                source="ast_analysis"
                            )
        except Exception:
            pass  # Fichier non parsable → ignoré

    def _check_django_settings(self):
        settings_paths = list(self.project_path.rglob("settings.py"))
        if not settings_paths:
            return

        for settings_file in settings_paths:
            try:
                content = settings_file.read_text(encoding="utf-8")
                lines = content.splitlines()
                for i, line in enumerate(lines, 1):
                    line_clean = line.strip()
                    if "DEBUG = True" in line_clean and not line_clean.startswith("#"):
                        self._add_vulnerability(
                            file_path=str(settings_file),
                            line_number=i,
                            vulnerability_type="Debug Mode Enabled",
                            code_snippet=line_clean,
                            severity="HIGH",
                            description="DEBUG = True in production exposes sensitive information",
                            remediation="Set DEBUG = False in production",
                            source="django_settings"
                        )
            except Exception as e:
                logger.error(f"Cannot read settings {settings_file}: {e}")

    def _add_vulnerability(self, **vuln_data):
        severity = vuln_data.get("severity", "MEDIUM").upper()
        vuln = {
            "id": f"TRAD-{len(self.vulnerabilities)+1:05d}",
            "source": vuln_data.get("source", "custom"),
            "severity": severity,
            "severity_score": SEVERITY_LEVELS.get(severity, 2),
            **{k: v for k, v in vuln_data.items() if k not in ("severity", "source")}
        }
        self.vulnerabilities.append(vuln)
        self.stats["vulnerabilities_found"] += 1
        self.stats[severity.lower()] += 1

    def _get_severity(self, vuln_type: str) -> str:
        mapping = {
            "sql_injection": "CRITICAL",
            "insecure_deserialization": "CRITICAL",
            "hardcoded_secret": "HIGH",
            "debug_true": "HIGH",
            "secret_key_hardcoded": "CRITICAL",
        }
        return mapping.get(vuln_type, "MEDIUM")

    def _get_description(self, vuln_type: str) -> str:
        desc = {
            "debug_true": "DEBUG mode should never be enabled in production",
            "secret_key_hardcoded": "Django SECRET_KEY must not be hardcoded",
            "hardcoded_secret": "Secrets should be stored in environment variables",
        }
        return desc.get(vuln_type, f"Security issue: {vuln_type}")

    def _get_remediation(self, vuln_type: str) -> str:
        rem = {
            "debug_true": "Set DEBUG = False and use environment-specific settings",
            "secret_key_hardcoded": "Use os.getenv('SECRET_KEY') or django-environ",
            "hardcoded_secret": "Use python-decouple or django-environ",
        }
        return rem.get(vuln_type, "Apply secure coding best practices")


# Test rapide
if __name__ == "__main__":
    PROJECT_PATH = Path.cwd().parent  # Ajuste selon ton projet
    scanner = TraditionalScanner(PROJECT_PATH)
    results = scanner.scan_project()
    print(json.dumps(results, indent=2)[:2000] + "...")