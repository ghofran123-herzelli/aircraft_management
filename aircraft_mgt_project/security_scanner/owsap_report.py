"""
OWASP_Report_Generator.py
Générateur de rapport avec classification OWASP Top 10 détaillée
"""

import json
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any
from collections import defaultdict

from config import REPORTS_DIR, OWASP_CATEGORIES


class OWASPReportGenerator:
    """
    Générateur de rapports avec classification OWASP Top 10
    """
    
    def __init__(self):
        self.timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        self.owasp_dir = REPORTS_DIR / 'owasp_classification'
        self.owasp_dir.mkdir(parents=True, exist_ok=True)
    
    def generate_owasp_report(self, scan_results: Dict[str, Any]) -> Dict[str, Path]:
        """
        Génère un rapport complet avec classification OWASP
        """
        print("\n" + "="*70)
        print("📊 GÉNÉRATION DU RAPPORT OWASP TOP 10")
        print("="*70)
        
        vulnerabilities = self._extract_vulnerabilities(scan_results)
        owasp_classification = self._classify_by_owasp(vulnerabilities)
        
        reports = {}
        
        # Rapport HTML interactif
        html_path = self.owasp_dir / f'OWASP_Report_{self.timestamp}.html'
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(self._generate_owasp_html(owasp_classification, scan_results))
        reports['html'] = html_path
        print(f"✅ Rapport HTML: {html_path}")
        
        # Rapport JSON structuré
        json_path = self.owasp_dir / f'OWASP_Report_{self.timestamp}.json'
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump({
                'timestamp': datetime.now().isoformat(),
                'owasp_classification': owasp_classification,
                'total_vulnerabilities': len(vulnerabilities),
                'owasp_categories': OWASP_CATEGORIES,
                'vulnerabilities': vulnerabilities
            }, f, indent=2, ensure_ascii=False)
        reports['json'] = json_path
        print(f"✅ Rapport JSON: {json_path}")
        
        # Rapport Markdown pour documentation
        md_path = self.owasp_dir / f'OWASP_Report_{self.timestamp}.md'
        with open(md_path, 'w', encoding='utf-8') as f:
            f.write(self._generate_owasp_markdown(owasp_classification, scan_results))
        reports['markdown'] = md_path
        print(f"✅ Rapport Markdown: {md_path}")
        
        # Afficher résumé console
        self._print_console_summary(owasp_classification)
        
        return reports
    
    def _extract_vulnerabilities(self, scan_results: Dict[str, Any]) -> List[Dict]:
        """
        Extraire toutes les vulnérabilités des résultats de scan
        """
        vulnerabilities = []
        
        # Depuis traditional_results
        if 'traditional_results' in scan_results:
            trad_vulns = scan_results['traditional_results'].get('vulnerabilities', [])
            for v in trad_vulns:
                v['scan_source'] = 'traditional'
                vulnerabilities.append(v)
        
        # Depuis ai_analysis_results
        if 'ai_analysis_results' in scan_results:
            for analysis in scan_results['ai_analysis_results']:
                ai_vulns = analysis.get('vulnerabilities', [])
                for v in ai_vulns:
                    v['scan_source'] = 'ai_agent'
                    v['file_path'] = analysis.get('file_path', v.get('file_path', 'unknown'))
                    vulnerabilities.append(v)
        
        # Depuis combined_vulnerabilities
        if 'combined_vulnerabilities' in scan_results:
            vulnerabilities.extend(scan_results['combined_vulnerabilities'])
        
        # Dédupliquer
        seen = set()
        unique_vulns = []
        for v in vulnerabilities:
            key = (v.get('file_path'), v.get('type'), v.get('line_number', 0))
            if key not in seen:
                seen.add(key)
                unique_vulns.append(v)
        
        return unique_vulns
    
    def _classify_by_owasp(self, vulnerabilities: List[Dict]) -> Dict[str, Any]:
        """
        Classifier les vulnérabilités par catégorie OWASP
        """
        classification = {}
        
        for owasp_code, owasp_name in OWASP_CATEGORIES.items():
            classification[owasp_code] = {
                'name': owasp_name,
                'vulnerabilities': [],
                'count': 0,
                'severity_breakdown': {
                    'CRITICAL': 0,
                    'HIGH': 0,
                    'MEDIUM': 0,
                    'LOW': 0
                }
            }
        
        # Classifier chaque vulnérabilité
        for vuln in vulnerabilities:
            owasp_category = vuln.get('owasp_category', '')
            
            # Extraire le code OWASP (A01, A02, etc.)
            owasp_code = None
            if owasp_category:
                if ':' in owasp_category:
                    owasp_code = owasp_category.split(':')[0]
                else:
                    # Essayer d'inférer depuis le type
                    owasp_code = self._infer_owasp_code(vuln.get('type', ''))
            else:
                owasp_code = self._infer_owasp_code(vuln.get('type', ''))
            
            if owasp_code and owasp_code in classification:
                classification[owasp_code]['vulnerabilities'].append(vuln)
                classification[owasp_code]['count'] += 1
                
                severity = vuln.get('severity', 'MEDIUM').upper()
                if severity in classification[owasp_code]['severity_breakdown']:
                    classification[owasp_code]['severity_breakdown'][severity] += 1
        
        return classification
    
    def _infer_owasp_code(self, vuln_type: str) -> str:
        """
        Inférer le code OWASP depuis le type de vulnérabilité
        """
        type_lower = vuln_type.lower()
        
        if any(x in type_lower for x in ['access', 'permission', 'authorization', 'idor']):
            return 'A01'
        if any(x in type_lower for x in ['crypto', 'secret', 'hardcoded', 'key']):
            return 'A02'
        if any(x in type_lower for x in ['injection', 'sql', 'xss', 'command']):
            return 'A03'
        if 'design' in type_lower:
            return 'A04'
        if any(x in type_lower for x in ['config', 'csrf', 'debug', 'cors']):
            return 'A05'
        if any(x in type_lower for x in ['component', 'dependency', 'version']):
            return 'A06'
        if any(x in type_lower for x in ['auth', 'authentication', 'session']):
            return 'A07'
        if any(x in type_lower for x in ['integrity', 'deserialization', 'pickle']):
            return 'A08'
        if any(x in type_lower for x in ['log', 'monitor']):
            return 'A09'
        if 'ssrf' in type_lower:
            return 'A10'
        
        return 'A05'  # Default: Security Misconfiguration
    
    def _generate_owasp_html(self, classification: Dict, scan_results: Dict) -> str:
        """
        Générer un rapport HTML interactif avec classification OWASP
        """
        total_vulns = sum(cat['count'] for cat in classification.values())
        score = scan_results.get('statistics', {}).get('security_score', 0)
        
        # Générer les cartes OWASP
        owasp_cards = ""
        for owasp_code in sorted(classification.keys()):
            cat = classification[owasp_code]
            if cat['count'] == 0:
                continue
            
            severity_color = self._get_severity_color(cat['severity_breakdown'])
            
            owasp_cards += f"""
            <div class="owasp-card" style="border-left: 5px solid {severity_color};">
                <div class="owasp-header">
                    <h2>{owasp_code}: {cat['name']}</h2>
                    <span class="badge" style="background: {severity_color};">{cat['count']} vulnérabilités</span>
                </div>
                <div class="severity-breakdown">
                    <span class="sev-critical">🔴 Critical: {cat['severity_breakdown']['CRITICAL']}</span>
                    <span class="sev-high">🟠 High: {cat['severity_breakdown']['HIGH']}</span>
                    <span class="sev-medium">🟡 Medium: {cat['severity_breakdown']['MEDIUM']}</span>
                    <span class="sev-low">🟢 Low: {cat['severity_breakdown']['LOW']}</span>
                </div>
                <div class="vulnerabilities-list">
                    {self._generate_vulnerability_items(cat['vulnerabilities'])}
                </div>
            </div>
            """
        
        return f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Rapport OWASP Top 10 - {self.timestamp}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: #1a202c;
            padding: 20px;
        }}
        
        .container {{
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            border-radius: 20px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            overflow: hidden;
        }}
        
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 60px 40px;
            text-align: center;
        }}
        
        .header h1 {{
            font-size: 3em;
            margin-bottom: 10px;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.2);
        }}
        
        .header p {{
            font-size: 1.2em;
            opacity: 0.9;
        }}
        
        .stats-container {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            padding: 40px;
            background: #f7fafc;
        }}
        
        .stat-card {{
            background: white;
            padding: 30px;
            border-radius: 15px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            text-align: center;
            transition: transform 0.3s;
        }}
        
        .stat-card:hover {{
            transform: translateY(-5px);
            box-shadow: 0 8px 12px rgba(0,0,0,0.15);
        }}
        
        .stat-value {{
            font-size: 3em;
            font-weight: bold;
            margin: 10px 0;
        }}
        
        .stat-label {{
            color: #718096;
            font-size: 1.1em;
        }}
        
        .content {{
            padding: 40px;
        }}
        
        .section-title {{
            font-size: 2em;
            margin: 40px 0 20px 0;
            color: #2d3748;
            border-bottom: 3px solid #667eea;
            padding-bottom: 10px;
        }}
        
        .owasp-card {{
            background: white;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            padding: 30px;
            margin-bottom: 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.05);
        }}
        
        .owasp-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 20px;
        }}
        
        .owasp-header h2 {{
            color: #2d3748;
            font-size: 1.5em;
        }}
        
        .badge {{
            padding: 8px 20px;
            border-radius: 20px;
            color: white;
            font-weight: bold;
            font-size: 0.9em;
        }}
        
        .severity-breakdown {{
            display: flex;
            gap: 20px;
            margin-bottom: 20px;
            padding: 15px;
            background: #f7fafc;
            border-radius: 8px;
        }}
        
        .severity-breakdown span {{
            font-size: 0.95em;
        }}
        
        .vulnerabilities-list {{
            margin-top: 20px;
        }}
        
        .vuln-item {{
            background: #f7fafc;
            padding: 20px;
            margin-bottom: 15px;
            border-radius: 8px;
            border-left: 4px solid #cbd5e0;
        }}
        
        .vuln-item.critical {{
            border-left-color: #dc2626;
            background: #fee;
        }}
        
        .vuln-item.high {{
            border-left-color: #f97316;
            background: #fef3f2;
        }}
        
        .vuln-item.medium {{
            border-left-color: #eab308;
            background: #fefce8;
        }}
        
        .vuln-item.low {{
            border-left-color: #22c55e;
            background: #f0fdf4;
        }}
        
        .vuln-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }}
        
        .vuln-title {{
            font-weight: bold;
            font-size: 1.1em;
            color: #1a202c;
        }}
        
        .vuln-severity {{
            padding: 4px 12px;
            border-radius: 12px;
            color: white;
            font-size: 0.85em;
            font-weight: bold;
        }}
        
        .vuln-details {{
            margin-top: 10px;
        }}
        
        .vuln-detail {{
            margin: 8px 0;
            font-size: 0.95em;
        }}
        
        .vuln-detail strong {{
            color: #4a5568;
            display: inline-block;
            width: 120px;
        }}
        
        .code-snippet {{
            background: #2d3748;
            color: #68d391;
            padding: 12px;
            border-radius: 6px;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
            margin: 10px 0;
            overflow-x: auto;
        }}
        
        .remediation {{
            background: #e6fffa;
            border-left: 4px solid #38b2ac;
            padding: 15px;
            margin-top: 10px;
            border-radius: 6px;
        }}
        
        .remediation strong {{
            color: #234e52;
        }}
        
        .footer {{
            background: #2d3748;
            color: white;
            padding: 30px;
            text-align: center;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Rapport OWASP Top 10</h1>
            <p>Analyse de sécurité selon les standards OWASP 2021</p>
            <p style="margin-top: 10px; font-size: 0.9em;">Généré le {datetime.now().strftime('%d/%m/%Y à %H:%M')}</p>
        </div>
        
        <div class="stats-container">
            <div class="stat-card">
                <div class="stat-label">Score de Sécurité</div>
                <div class="stat-value" style="color: {'#22c55e' if score >= 80 else '#f97316' if score >= 60 else '#dc2626'};">
                    {score}/100
                </div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Total Vulnérabilités</div>
                <div class="stat-value" style="color: #667eea;">{total_vulns}</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Catégories OWASP Impactées</div>
                <div class="stat-value" style="color: #764ba2;">
                    {sum(1 for cat in classification.values() if cat['count'] > 0)}/10
                </div>
            </div>
        </div>
        
        <div class="content">
            <h2 class="section-title">📋 Vulnérabilités par Catégorie OWASP</h2>
            {owasp_cards if owasp_cards else '<p style="text-align:center; padding:40px; color:#718096;">✅ Aucune vulnérabilité détectée selon OWASP Top 10</p>'}
        </div>
        
        <div class="footer">
            <p>Rapport généré par AI Security Scanner</p>
            <p style="margin-top: 10px; font-size: 0.9em;">Classification selon OWASP Top 10 2021</p>
        </div>
    </div>
</body>
</html>"""
    
    def _generate_vulnerability_items(self, vulnerabilities: List[Dict]) -> str:
        """
        Générer les items HTML pour chaque vulnérabilité
        """
        if not vulnerabilities:
            return '<p style="color:#718096;">Aucune vulnérabilité dans cette catégorie</p>'
        
        items = ""
        for vuln in vulnerabilities[:20]:  # Limiter à 20 par catégorie
            severity = vuln.get('severity', 'MEDIUM').upper()
            severity_class = severity.lower()
            
            severity_colors = {
                'CRITICAL': '#dc2626',
                'HIGH': '#f97316',
                'MEDIUM': '#eab308',
                'LOW': '#22c55e'
            }
            
            items += f"""
            <div class="vuln-item {severity_class}">
                <div class="vuln-header">
                    <span class="vuln-title">{vuln.get('type', 'Unknown').replace('_', ' ').title()}</span>
                    <span class="vuln-severity" style="background: {severity_colors.get(severity, '#718096')};">
                        {severity}
                    </span>
                </div>
                <div class="vuln-details">
                    <div class="vuln-detail">
                        <strong>📁 Fichier:</strong> 
                        {Path(vuln.get('file_path', 'N/A')).name}
                    </div>
                    <div class="vuln-detail">
                        <strong>📍 Ligne:</strong> 
                        {vuln.get('line_number', 'N/A')}
                    </div>
                    <div class="vuln-detail">
                        <strong>⚠️ Description:</strong> 
                        {vuln.get('description', 'No description')}
                    </div>
                    {f'<div class="code-snippet">{vuln.get("code_snippet", "")[:200]}</div>' if vuln.get('code_snippet') else ''}
                    <div class="remediation">
                        <strong>💡 Solution:</strong> 
                        {vuln.get('remediation', 'Appliquer les bonnes pratiques de sécurité')}
                    </div>
                </div>
            </div>
            """
        
        if len(vulnerabilities) > 20:
            items += f'<p style="color:#718096; text-align:center; margin-top:20px;">... et {len(vulnerabilities) - 20} autres vulnérabilités</p>'
        
        return items
    
    def _generate_owasp_markdown(self, classification: Dict, scan_results: Dict) -> str:
        """
        Générer un rapport Markdown pour documentation
        """
        lines = [
            "# 🛡️ Rapport OWASP Top 10\n",
            f"**Généré le:** {datetime.now().strftime('%d/%m/%Y à %H:%M')}\n",
            f"**Score de sécurité:** {scan_results.get('statistics', {}).get('security_score', 0)}/100\n",
            "\n---\n",
            "\n## 📊 Résumé Exécutif\n"
        ]
        
        total_vulns = sum(cat['count'] for cat in classification.values())
        lines.append(f"- **Total de vulnérabilités:** {total_vulns}\n")
        lines.append(f"- **Catégories OWASP impactées:** {sum(1 for cat in classification.values() if cat['count'] > 0)}/10\n")
        
        lines.append("\n## 🎯 Vulnérabilités par Catégorie OWASP\n")
        
        for owasp_code in sorted(classification.keys()):
            cat = classification[owasp_code]
            if cat['count'] == 0:
                continue
            
            lines.append(f"\n### {owasp_code}: {cat['name']}\n")
            lines.append(f"**Nombre de vulnérabilités:** {cat['count']}\n\n")
            
            lines.append("**Répartition par sévérité:**\n")
            lines.append(f"- 🔴 Critical: {cat['severity_breakdown']['CRITICAL']}\n")
            lines.append(f"- 🟠 High: {cat['severity_breakdown']['HIGH']}\n")
            lines.append(f"- 🟡 Medium: {cat['severity_breakdown']['MEDIUM']}\n")
            lines.append(f"- 🟢 Low: {cat['severity_breakdown']['LOW']}\n\n")
            
            lines.append("**Détail des vulnérabilités:**\n\n")
            
            for i, vuln in enumerate(cat['vulnerabilities'][:10], 1):
                severity = vuln.get('severity', 'MEDIUM')
                emoji = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}.get(severity, '⚪')
                
                lines.append(f"{i}. {emoji} **[{severity}] {vuln.get('type', 'Unknown').replace('_', ' ').title()}**\n")
                lines.append(f"   - **Fichier:** `{vuln.get('file_path', 'N/A')}`\n")
                lines.append(f"   - **Ligne:** {vuln.get('line_number', 'N/A')}\n")
                lines.append(f"   - **Description:** {vuln.get('description', 'N/A')}\n")
                lines.append(f"   - **Solution:** {vuln.get('remediation', 'Appliquer les bonnes pratiques')}\n\n")
            
            if len(cat['vulnerabilities']) > 10:
                lines.append(f"   *... et {len(cat['vulnerabilities']) - 10} autres vulnérabilités*\n\n")
        
        lines.append("\n---\n")
        lines.append("\n## 💡 Recommandations Globales\n\n")
        
        recommendations = scan_results.get('recommendations', [])
        if recommendations:
            for rec in recommendations[:10]:
                if isinstance(rec, dict):
                    lines.append(f"- **{rec.get('vulnerability_type', 'General')}:** {rec.get('recommendation', '')}\n")
                else:
                    lines.append(f"- {rec}\n")
        else:
            lines.append("- Continuer à suivre les bonnes pratiques de sécurité Django\n")
            lines.append("- Effectuer des audits réguliers\n")
            lines.append("- Maintenir les dépendances à jour\n")
        
        return "".join(lines)
    
    def _get_severity_color(self, severity_breakdown: Dict) -> str:
        """
        Déterminer la couleur selon la sévérité la plus élevée
        """
        if severity_breakdown['CRITICAL'] > 0:
            return '#dc2626'
        elif severity_breakdown['HIGH'] > 0:
            return '#f97316'
        elif severity_breakdown['MEDIUM'] > 0:
            return '#eab308'
        else:
            return '#22c55e'
    
    def _print_console_summary(self, classification: Dict):
        """
        Afficher un résumé dans la console
        """
        print("\n" + "="*70)
        print("📊 RÉSUMÉ PAR CATÉGORIE OWASP")
        print("="*70)
        
        for owasp_code in sorted(classification.keys()):
            cat = classification[owasp_code]
            if cat['count'] == 0:
                continue
            
            print(f"\n{owasp_code}: {cat['name']}")
            print(f"  Total: {cat['count']} vulnérabilités")
            print(f"  🔴 Critical: {cat['severity_breakdown']['CRITICAL']}  "
                  f"🟠 High: {cat['severity_breakdown']['HIGH']}  "
                  f"🟡 Medium: {cat['severity_breakdown']['MEDIUM']}  "
                  f"🟢 Low: {cat['severity_breakdown']['LOW']}")
        
        print("\n" + "="*70)


# Test
if __name__ == '__main__':
    print("✅ OWASP Report Generator")
    print("Génère des rapports avec classification OWASP Top 10 détaillée")