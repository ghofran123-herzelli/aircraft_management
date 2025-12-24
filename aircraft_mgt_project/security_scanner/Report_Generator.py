"""
report_generator.py
Génère DEUX rapports TOTALEMENT SÉPARÉS :
1. Traditional Scan → FORMAT ULTRA TECHNIQUE (style hacker/hexadécimal)
2. AI Agent Scan     → FORMAT TRÈS LISIBLE (style moderne)
"""

import json
import csv
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List

from config import REPORTS_DIR

logger = logging.getLogger(__name__)


class ReportGenerator:
    """
    Génère des rapports strictement séparés avec formats différents
    """

    def __init__(self):
        self.timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')

        # Dossiers PHYSIQUEMENT SÉPARÉS
        self.traditional_dir = REPORTS_DIR / 'traditional_scan'
        self.ai_dir = REPORTS_DIR / 'ai_agent_scan'

        self.traditional_dir.mkdir(parents=True, exist_ok=True)
        self.ai_dir.mkdir(parents=True, exist_ok=True)

    # RAPPORT 1 : TRADITIONAL SCAN (FORMAT TECHNIQUE)
    def generate_traditional_report(self, results: Dict[str, Any]) -> Dict[str, Path]:
        logger.info("Génération du rapport Traditional Scan (FORMAT TECHNIQUE)...")
        reports = {}
        vulns = results.get('vulnerabilities', [])
        stats = results.get('statistics', {})

        # JSON (format brut)
        json_path = self.traditional_dir / f'TRAD_SCAN_{self.timestamp}.json'
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump({
                "scan_type": "STATIC_ANALYSIS",
                "exec_time": datetime.now().isoformat(),
                "tools": ["BANDIT_V1.9", "SAFETY_V3.7", "OWASP_ZAP", "REGEX_PATTERNS", "AST_PARSER"],
                "metrics": {
                    "total_findings": len(vulns),
                    "files_proc": stats.get('files_scanned', 0),
                    "exec_duration_sec": results.get('duration_seconds', 0)
                },
                "findings": vulns
            }, f, indent=2, ensure_ascii=False)
        reports['json'] = json_path

        # HTML (version technique incompréhensible)
        html_path = self.traditional_dir / f'TRAD_REPORT_{self.timestamp}.html'
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(self._build_technical_html(results))
        reports['html'] = html_path

        # CSV + LOG
        self._write_csv(vulns, self.traditional_dir / f'trad_findings_{self.timestamp}.csv')
        with open(self.traditional_dir / f'SCAN_LOG_{self.timestamp}.txt', 'w', encoding='utf-8') as f:
            f.write(self._build_technical_log(results))

        logger.info(f"Rapport Traditional → {self.traditional_dir}")
        return reports

    # RAPPORT 2 : AI AGENT SCAN (FORMAT LISIBLE)
    def generate_ai_report(self, results: Dict[str, Any]) -> Dict[str, Path]:
        logger.info("Génération du rapport AI Agent Scan (FORMAT LISIBLE)...")
        reports = {}
        vulns = (results.get('combined_vulnerabilities') or
                 results.get('vulnerabilities', []) or
                 results.get('ai_analysis_results', []))

        stats = results.get('statistics', {})
        score = stats.get('security_score', 0)

        # JSON (format structuré lisible)
        json_path = self.ai_dir / f'AI_AGENT_REPORT_{self.timestamp}.json'
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump({
                "type_rapport": "Analyse IA Approfondie",
                "généré_le": datetime.now().isoformat(),
                "modèle_ia": "Google Gemini 1.5 Flash",
                "type_analyse": "Analyse contextuelle et sémantique du code",
                "score_sécurité": score,
                "total_problèmes": len(vulns),
                "problèmes_détectés": vulns,
                "recommandations": results.get('recommendations', [])
            }, f, indent=2, ensure_ascii=False)
        reports['json'] = json_path

        # HTML (version lisible et belle)
        html_path = self.ai_dir / f'AI_AGENT_REPORT_{self.timestamp}.html'
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(self._build_readable_html(results))
        reports['html'] = html_path

        # Plan de remédiation Markdown
        with open(self.ai_dir / f'PLAN_REMEDIATION_{self.timestamp}.md', 'w', encoding='utf-8') as f:
            f.write(self._build_remediation_plan(vulns))

        logger.info(f"Rapport AI Agent → {self.ai_dir}")
        return reports

    # HTML TECHNIQUE (Traditional - ULTRA incompréhensible)
    def _build_technical_html(self, results: Dict) -> str:
        vulns = results.get('vulnerabilities', [])[:100]
        stats = results.get('statistics', {})

        rows = ""
        for idx, v in enumerate(vulns):
            sev_hex = {'CRITICAL': 'FF', 'HIGH': 'EE', 'MEDIUM': 'AA', 'LOW': '44'}.get(v.get('severity', 'LOW'), '00')
            tool_code = {'bandit': 'BDT', 'safety': 'SFT', 'custom_patterns': 'PTN', 'ast_analysis': 'AST'}.get(v.get('source', 'N/A'), 'UNK')
            vtype_hash = hex(hash(v.get('vulnerability_type', 'UNK')) % 0xFFFF)[2:].upper().zfill(4)
            file_hash = hex(hash(v.get('file_path', '')) % 0xFFFF)[2:].upper().zfill(4)
            line_hex = hex(v.get('line_number', 0))[2:].upper().zfill(4)
            
            rows += f"""
            <tr style="font-family: 'Courier New', monospace; font-size: 10px;">
                <td style="color:#00ff00;">0x{idx:04X}</td>
                <td style="color:#ff0000; font-weight:bold;">0x{sev_hex}</td>
                <td>{tool_code}</td>
                <td>0x{vtype_hash}</td>
                <td>FILE_0x{file_hash}</td>
                <td>0x{line_hex}</td>
                <td style="max-width:200px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:#888;">
                    {v.get('description', 'N/A')[:60]}...
                </td>
            </tr>"""

        exec_id = hex(hash(self.timestamp) % 0xFFFFFFFF)[2:].upper().zfill(8)
        process_id = os.getpid()
        
        return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>STATIC_ANALYZER_EXEC_0x{exec_id}</title>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Roboto+Mono:wght@400;700&display=swap');
        
        body {{ 
            font-family: 'Roboto Mono', 'Courier New', monospace; 
            background: #000000; 
            color: #00ff00; 
            padding: 0;
            margin: 0;
            font-size: 11px;
            overflow-x: hidden;
        }}
        .terminal {{ 
            max-width: 100%; 
            margin: 0;
            background: #0a0a0a; 
            padding: 20px;
            border: 1px solid #00ff00;
        }}
        .header {{
            background: #001100;
            padding: 15px;
            margin-bottom: 20px;
            border: 1px solid #00ff00;
            font-family: monospace;
        }}
        .header-line {{
            color: #00ff00;
            margin: 3px 0;
            letter-spacing: 1px;
        }}
        .blink {{
            animation: blink 1s infinite;
        }}
        @keyframes blink {{
            0%, 50% {{ opacity: 1; }}
            51%, 100% {{ opacity: 0; }}
        }}
        h1 {{ 
            color: #00ff00; 
            text-align: center;
            font-family: monospace;
            letter-spacing: 8px;
            font-size: 24px;
            text-shadow: 0 0 10px #00ff00;
            margin: 20px 0;
        }}
        .system-info {{
            background: #001a00;
            padding: 10px;
            margin: 15px 0;
            border-left: 3px solid #00ff00;
            font-size: 10px;
        }}
        .metric {{
            color: #00ff00;
            font-weight: bold;
        }}
        table {{ 
            width: 100%; 
            border-collapse: collapse; 
            margin-top: 20px; 
            font-size: 10px;
            border: 1px solid #003300;
        }}
        th {{ 
            background: #001100; 
            padding: 10px 5px; 
            color: #00ff00;
            border: 1px solid #003300;
            text-align: left;
            font-weight: 700;
        }}
        td {{ 
            padding: 8px 5px; 
            border: 1px solid #002200; 
            color: #00dd00;
        }}
        tr:hover {{ 
            background: #001a00; 
            box-shadow: 0 0 5px #00ff00;
        }}
        .footer {{
            margin-top: 30px;
            padding: 15px;
            background: #001100;
            border: 1px solid #00ff00;
            text-align: center;
        }}
        .hex-value {{ color: #ffff00; }}
        .critical {{ color: #ff0000; font-weight: bold; }}
    </style>
</head>
<body>
<div class="terminal">
    <div class="header">
        <div class="header-line">████████████████████████████████████████████████████████████████████</div>
        <div class="header-line">█ STATIC CODE ANALYZER v2.1.3 [BUILD 20251129] █ EXEC_ID: 0x{exec_id} █</div>
        <div class="header-line">████████████████████████████████████████████████████████████████████</div>
    </div>
    
    <h1>SCAN_EXEC_REPORT <span class="blink">_</span></h1>
    
    <div class="system-info">
        <div>[SYS_INFO]</div>
        <div>  TIMESTAMP........: {datetime.now().isoformat()}</div>
        <div>  PROCESS_ID.......: 0x{process_id:04X} (DEC:{process_id})</div>
        <div>  EXEC_ID..........: 0x{exec_id}</div>
        <div>  SCANNER_ENGINE...: BANDIT_v1.9.2 | SAFETY_v3.7.0 | AST_WALKER | REGEX_MATCHER</div>
        <div>  SCAN_MODE........: DEEP_STATIC_ANALYSIS</div>
    </div>
    
    <div class="system-info">
        <div>[METRICS_0x0001]</div>
        <div>  FILES_PROC.......: <span class="metric">0x{stats.get('files_scanned', 0):04X}</span> (DEC: {stats.get('files_scanned', 0)})</div>
        <div>  ISSUES_FOUND.....: <span class="metric critical">0x{len(vulns):04X}</span> (DEC: {len(vulns)})</div>
        <div>  SEV_CRITICAL.....: <span class="hex-value">0x{stats.get('critical', 0):02X}</span></div>
        <div>  SEV_HIGH.........: <span class="hex-value">0x{stats.get('high', 0):02X}</span></div>
        <div>  SEV_MEDIUM.......: <span class="hex-value">0x{stats.get('medium', 0):02X}</span></div>
        <div>  SEV_LOW..........: <span class="hex-value">0x{stats.get('low', 0):02X}</span></div>
        <div>  EXEC_TIME........: {results.get('duration_seconds', 0):.3f}s</div>
        <div>  MEMORY_ALLOC.....: {len(vulns) * 256}B (ESTIMATED)</div>
    </div>
    
    <h2 style="color:#00ff00; margin-top:30px; font-size:14px;">[ISSUE_REGISTRY_TABLE]</h2>
    <table>
        <tr>
            <th>IDX</th>
            <th>SEV_HEX</th>
            <th>SRC</th>
            <th>TYPE_HASH</th>
            <th>FILE_REF</th>
            <th>LINE_HEX</th>
            <th>DESC</th>
        </tr>
        {rows or "<tr><td colspan='7' style='text-align:center; color:#666'>0x0000 ISSUES_DETECTED</td></tr>"}
    </table>
    
    <div class="footer">
        <div>[STATUS] SCAN_COMPLETE | EXIT_CODE: 0x00 (SUCCESS)</div>
        <div>[OUTPUT] REPORTS_DIR: /reports/traditional_scan/</div>
        <div style="margin-top:10px; color:#666;">████ END_OF_TRANSMISSION ████</div>
    </div>
</div>
</body>
</html>"""

    # HTML LISIBLE (AI Agent - compréhensible)
    def _build_readable_html(self, results: Dict) -> str:
        vulns = (results.get('combined_vulnerabilities') or
                results.get('vulnerabilities', []) or [])
        score = results.get('statistics', {}).get('security_score', 0)
        
        # Couleur selon le score
        if score >= 80:
            score_color = "#22c55e"
            score_text = "Excellent"
        elif score >= 60:
            score_color = "#f59e0b"
            score_text = "Moyen"
        else:
            score_color = "#ef4444"
            score_text = "Faible"

        cards = ""
        for v in vulns[:30]:
            sev = v.get('severity', 'LOW')
            sev_colors = {
                'CRITICAL': '#dc2626',
                'HIGH': '#f97316',
                'MEDIUM': '#eab308',
                'LOW': '#22c55e'
            }
            sev_color = sev_colors.get(sev, '#6b7280')
            
            cards += f"""
            <div style="background:rgba(255,255,255,0.08); padding:25px; margin:20px 0; border-radius:12px; border-left:5px solid {sev_color};">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:15px;">
                    <h3 style="margin:0; color:{sev_color}; font-size:1.2em;">[{sev}] {v.get('vulnerability_type', 'Problème Détecté')}</h3>
                    <span style="background:{sev_color}; color:white; padding:5px 15px; border-radius:20px; font-size:0.9em;">{sev}</span>
                </div>
                <div style="margin:10px 0;">
                    <strong style="color:#a78bfa;">📁 Fichier :</strong> 
                    <code style="background:rgba(0,0,0,0.3); padding:3px 8px; border-radius:4px;">{Path(v.get('file_path', '')).name}</code>
                </div>
                <div style="margin:10px 0;">
                    <strong style="color:#a78bfa;">⚠️ Risque :</strong> 
                    <span style="color:#e2e8f0;">{v.get('description', 'N/A')}</span>
                </div>
                <div style="margin:10px 0;">
                    <strong style="color:#a78bfa;">💡 Solution :</strong> 
                    <span style="color:#86efac;">{v.get('remediation', 'À corriger selon les bonnes pratiques')}</span>
                </div>
            </div>"""

        return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Rapport AI Agent - {self.timestamp}</title>
    <style>
        body {{ 
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif; 
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); 
            color: white; 
            padding: 40px;
            margin: 0;
        }}
        .container {{ 
            max-width: 1200px; 
            margin: auto; 
            background: rgba(0,0,0,0.4); 
            padding: 50px; 
            border-radius: 20px;
            backdrop-filter: blur(10px);
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
        }}
        h1 {{ 
            text-align: center; 
            font-size: 3em; 
            margin-bottom: 10px;
            background: linear-gradient(to right, #a78bfa, #ec4899);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}
        .subtitle {{
            text-align: center;
            font-size: 1.3em;
            color: #e9d5ff;
            margin-bottom: 40px;
        }}
        .score-container {{
            text-align: center;
            margin: 40px 0;
            padding: 40px;
            background: rgba(255,255,255,0.1);
            border-radius: 20px;
        }}
        .score {{ 
            font-size: 90px; 
            font-weight: bold;
            color: {score_color}; 
            text-shadow: 0 0 20px {score_color};
        }}
        .score-label {{
            font-size: 1.5em;
            color: #e9d5ff;
            margin-top: 10px;
        }}
        h2 {{ 
            text-align: center; 
            margin: 40px 0 30px 0;
            font-size: 2em;
            color: #e9d5ff;
        }}
        .empty-state {{
            text-align: center;
            padding: 60px;
            color: #c4b5fd;
            font-size: 1.3em;
        }}
    </style>
</head>
<body>
<div class="container">
    <h1>🤖 Rapport d'Analyse IA</h1>
    <div class="subtitle">Analyse Profonde avec Google Gemini 1.5 Flash</div>
    
    <div class="score-container">
        <div class="score">{score:.0f}/100</div>
        <div class="score-label">Score de Sécurité : {score_text}</div>
    </div>
    
    <h2>🔍 {len(vulns)} Problème{'s' if len(vulns) > 1 else ''} Détecté{'s' if len(vulns) > 1 else ''}</h2>
    
    {cards if cards else '<div class="empty-state">✅ Aucun problème détecté par l\'IA<br>Votre code semble sécurisé !</div>'}
    
    <div style="margin-top:60px; padding:30px; background:rgba(167,139,250,0.2); border-radius:15px; text-align:center;">
        <h3 style="color:#e9d5ff; margin-top:0;">📊 Rapport Généré</h3>
        <p style="color:#c4b5fd;">Analyse terminée le {datetime.now().strftime('%d/%m/%Y à %H:%M')}</p>
        <p style="color:#c4b5fd; font-size:0.9em;">Modèle : Gemini 1.5 Flash | Type : Analyse Contextuelle</p>
    </div>
</div>
</body>
</html>"""

    # Helpers
    def _build_technical_log(self, results: Dict) -> str:
        return f"""[STATIC_ANALYSIS_LOG]
timestamp={datetime.now().isoformat()}
scan_id=TRAD_{self.timestamp}
tools=BANDIT|SAFETY|OWASP_ZAP|AST|REGEX
findings_count={len(results.get('vulnerabilities', []))}
files_processed={results.get('statistics', {}).get('files_scanned', 0)}
exec_duration_sec={results.get('duration_seconds', 0):.2f}
status=COMPLETE
output_dir=reports/traditional_scan/
"""

    def _build_remediation_plan(self, vulns: List[Dict]) -> str:
        lines = [f"# 💡 Plan de Remédiation Détaillé\n"]
        lines.append(f"**Généré le** : {datetime.now().strftime('%d/%m/%Y à %H:%M')}\n")
        lines.append(f"**Nombre de problèmes** : {len(vulns)}\n")
        lines.append("---\n")
        
        for i, v in enumerate(vulns[:25], 1):
            sev = v.get('severity', 'LOW')
            emoji = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}.get(sev, '⚪')
            
            lines.append(f"\n## {i}. {emoji} [{sev}] {v.get('vulnerability_type', 'Problème')}\n")
            lines.append(f"**📁 Fichier** : `{v.get('file_path', 'N/A')}`\n")
            lines.append(f"**📍 Ligne** : {v.get('line_number', 'N/A')}\n")
            lines.append(f"\n**⚠️ Description** :\n{v.get('description', 'Aucune description')}\n")
            lines.append(f"\n**💡 Solution Recommandée** :\n{v.get('remediation', 'Appliquer les bonnes pratiques de sécurité')}\n")
            lines.append("\n---\n")
        
        return "\n".join(lines)

    def _write_csv(self, vulns: List[Dict], path: Path):
        if not vulns:
            return
        keys = ['severity', 'vulnerability_type', 'file_path', 'line_number', 'description', 'source']
        with open(path, 'w', newline='', encoding='utf-8') as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader()
            for v in vulns:
                w.writerow({k: v.get(k, '') for k in keys})


# Test
if __name__ == '__main__':
    print("ReportGenerator prêt → 2 formats différents")
    print("→ Traditional: Format technique/incompréhensible")
    print("→ AI Agent: Format lisible/compréhensible")