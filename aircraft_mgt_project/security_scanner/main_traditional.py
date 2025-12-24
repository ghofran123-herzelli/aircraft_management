"""
main_traditional_standalone.py
Lance UNIQUEMENT le scan traditionnel avec rapport illisible automatique
"""

import sys
import logging
import logging.config
from pathlib import Path
from datetime import datetime

from config import LOGGING_CONFIG, DJANGO_PROJECT_PATH, REPORTS_DIR
from traditionnel_security_scanner import TraditionalScanner
from Report_Generator import ReportGenerator

# Configure logging
logging.config.dictConfig(LOGGING_CONFIG)
logger = logging.getLogger(__name__)


def print_banner_technical():
    """Bannière style terminal/hacker"""
    banner = """
╔═══════════════════════════════════════════════════════════════════╗
║  [0x5343414E] STATIC CODE ANALYZER v2.1.3 [BUILD 20251129]       ║
║  [0x5354415254] TRADITIONAL SECURITY SCAN ENGINE                 ║
║  [0x544F4F4C53] BANDIT | SAFETY | AST | REGEX | OWASP           ║
╚═══════════════════════════════════════════════════════════════════╝
"""
    print(banner)


def print_results_hexadecimal(results: dict):
    """Affiche les résultats en format hexadécimal illisible"""
    stats = results.get('statistics', {})
    vulns = results.get('vulnerabilities', [])
    
    print("\n" + "="*70)
    print("[0x524553554C5453] SCAN EXECUTION RESULTS")
    print("="*70)
    
    # Statistiques en hex
    print(f"\n[METRICS_0x0001]")
    print(f"  FILES_PROC.......: 0x{stats.get('files_scanned', 0):04X} (DEC: {stats.get('files_scanned', 0)})")
    print(f"  ISSUES_FOUND.....: 0x{stats.get('vulnerabilities_found', 0):04X} (DEC: {stats.get('vulnerabilities_found', 0)})")
    print(f"  SEV_CRITICAL.....: 0x{stats.get('critical', 0):02X} (DEC: {stats.get('critical', 0)})")
    print(f"  SEV_HIGH.........: 0x{stats.get('high', 0):02X} (DEC: {stats.get('high', 0)})")
    print(f"  SEV_MEDIUM.......: 0x{stats.get('medium', 0):02X} (DEC: {stats.get('medium', 0)})")
    print(f"  SEV_LOW..........: 0x{stats.get('low', 0):02X} (DEC: {stats.get('low', 0)})")
    print(f"  EXEC_TIME........: {results.get('duration_seconds', 0):.3f}s")
    
    print(f"\n[TOOL_BREAKDOWN]")
    by_tool = stats.get('by_tool', {})
    print(f"  BANDIT...........: 0x{by_tool.get('bandit', 0):04X}")
    print(f"  SAFETY...........: 0x{by_tool.get('safety', 0):04X}")
    print(f"  CUSTOM_PATTERNS..: 0x{by_tool.get('custom', 0):04X}")
    
    # Top 10 vulnérabilités en format technique
    print(f"\n[TOP_ISSUES_0x000A]")
    print("  IDX  | SEV_HEX | TYPE_HASH  | FILE_HASH  | LINE_HEX | SOURCE")
    print("  " + "-"*68)
    
    for i, vuln in enumerate(vulns[:10], 1):
        sev = vuln.get('severity', 'LOW')
        sev_hex = {'CRITICAL': 'FF', 'HIGH': 'EE', 'MEDIUM': 'AA', 'LOW': '44'}.get(sev, '00')
        
        # Hash du type de vulnérabilité
        vtype = vuln.get('vulnerability_type', 'UNKNOWN')
        type_hash = hex(hash(vtype) % 0xFFFF)[2:].upper().zfill(4)
        
        # Hash du fichier
        file_path = vuln.get('file_path', '')
        file_hash = hex(hash(file_path) % 0xFFFF)[2:].upper().zfill(4)
        
        # Ligne en hex
        line_num = vuln.get('line_number', 0)
        line_hex = hex(line_num)[2:].upper().zfill(4)
        
        source = vuln.get('source', 'N/A')[:6].upper()
        
        print(f"  {i:04d} | 0x{sev_hex}  | 0x{type_hash} | 0x{file_hash} | 0x{line_hex} | {source}")
    
    if len(vulns) > 10:
        remaining = len(vulns) - 10
        print(f"\n  [+] {remaining} additional issues in full report...")
    
    print("\n" + "="*70)
    print("[STATUS] SCAN_COMPLETE | EXIT_CODE: 0x00 (SUCCESS)")
    print("="*70 + "\n")


def run_traditional_scan_with_report():
    """
    Lance le scan traditionnel et génère automatiquement le rapport illisible
    """
    print_banner_technical()
    
    logger.info("🚀 Démarrage du scan traditionnel...")
    start_time = datetime.now()
    
    try:
        # Vérifier que le projet existe
        project_path = Path(DJANGO_PROJECT_PATH)
        if not project_path.exists():
            logger.error(f"❌ Projet introuvable: {project_path}")
            return
        
        logger.info(f"📂 Projet: {project_path}")
        
        # ===== PHASE 1: SCAN TRADITIONNEL =====
        print("\n[PHASE_0x01] EXECUTING STATIC ANALYSIS...")
        print("-" * 70)
        
        traditional_scanner = TraditionalScanner(str(project_path))
        results = traditional_scanner.scan_project()
        
        # Afficher résultats en format technique/hex
        print_results_hexadecimal(results)
        
        # ===== PHASE 2: GÉNÉRATION DU RAPPORT HTML =====
        print("\n[PHASE_0x02] GENERATING TECHNICAL REPORT...")
        print("-" * 70)
        
        report_generator = ReportGenerator()
        reports = report_generator.generate_traditional_report(results)
        
        # Afficher les chemins des rapports
        print("\n[REPORTS_GENERATED]")
        for format_type, path in reports.items():
            print(f"  [{format_type.upper()}] {path}")
        
        # ===== RÉSUMÉ FINAL =====
        duration = (datetime.now() - start_time).total_seconds()
        
        print("\n" + "="*70)
        print("[EXECUTION_SUMMARY]")
        print("="*70)
        print(f"  DURATION........: {duration:.2f}s")
        print(f"  REPORTS_DIR.....: {REPORTS_DIR / 'traditional_scan'}")
        print(f"  EXIT_STATUS.....: 0x00 (SUCCESS)")
        print("="*70 + "\n")
        
        # Ouvrir automatiquement le rapport HTML (optionnel)
        html_report = reports.get('html')
        if html_report:
            print(f"💡 Pour voir le rapport détaillé, ouvrez:")
            print(f"   {html_report}\n")
            
            # Demander si on veut ouvrir automatiquement
            try:
                import webbrowser
                response = input("Voulez-vous ouvrir le rapport HTML maintenant? (o/N): ")
                if response.lower() in ['o', 'oui', 'y', 'yes']:
                    webbrowser.open(str(html_report))
                    print("✅ Rapport ouvert dans votre navigateur")
            except:
                pass
        
        return results
    
    except KeyboardInterrupt:
        logger.warning("\n⚠️  Scan interrompu par l'utilisateur")
        sys.exit(130)
    except Exception as e:
        logger.error(f"❌ Erreur fatale: {e}", exc_info=True)
        sys.exit(1)


def main():
    """Point d'entrée principal"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Traditional Security Scanner - Format technique/hexadécimal',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples:
  # Scan avec rapport automatique
  python main_traditional_standalone.py
  
  # Avec projet personnalisé
  python main_traditional_standalone.py --path /chemin/projet
        """
    )
    
    parser.add_argument(
        '--path',
        type=str,
        help='Chemin vers le projet Django (optionnel)'
    )
    
    args = parser.parse_args()
    
    # Mettre à jour le chemin si fourni
    if args.path:
        import config
        config.DJANGO_PROJECT_PATH = Path(args.path)
    
    # Lancer le scan avec génération automatique du rapport
    run_traditional_scan_with_report()


if __name__ == '__main__':
    main()