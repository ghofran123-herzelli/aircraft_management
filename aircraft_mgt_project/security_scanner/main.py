"""
main_improved.py
Version améliorée avec classification OWASP et rapports détaillés
"""

import sys
import logging
import logging.config
from pathlib import Path
from datetime import datetime

from config import LOGGING_CONFIG, DJANGO_PROJECT_PATH, REPORTS_DIR
from traditionnel_security_scanner import TraditionalScanner
from llm_analyzer import LLMAnalyzer
from owsap_report import OWASPReportGenerator
from Ai_agent_scanner import AIAgentScanner

# Configure logging
logging.config.dictConfig(LOGGING_CONFIG)
logger = logging.getLogger(__name__)


def print_banner():
    """Afficher la bannière"""
    banner = """
╔═══════════════════════════════════════════════════════════════════╗
║                                                                   ║
║     🛡️  AI-Powered Django Security Scanner v2.0                  ║
║                                                                   ║
║     ✨ Nouvelle Version avec Classification OWASP Top 10         ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════════╝
"""
    print(banner)


def run_full_scan():
    """
    Exécuter un scan complet avec AI Agent et classification OWASP
    """
    print_banner()
    
    logger.info("🚀 Démarrage du scan complet...")
    start_time = datetime.now()
    
    try:
        # Vérifier que le projet existe
        project_path = Path(DJANGO_PROJECT_PATH)
        if not project_path.exists():
            logger.error(f"❌ Projet introuvable: {project_path}")
            return
        
        logger.info(f"📂 Projet: {project_path}")
        
        # ===== PHASE 1: SCAN TRADITIONNEL =====
        print("\n" + "="*70)
        print("🔧 PHASE 1: SCAN DE SÉCURITÉ TRADITIONNEL")
        print("="*70)
        
        traditional_scanner = TraditionalScanner(str(project_path))
        traditional_results = traditional_scanner.scan_project()
        
        trad_stats = traditional_results.get('statistics', {})
        logger.info(f"✅ Scan traditionnel terminé:")
        logger.info(f"   - Fichiers scannés: {trad_stats.get('files_scanned', 0)}")
        logger.info(f"   - Vulnérabilités: {trad_stats.get('vulnerabilities_found', 0)}")
        logger.info(f"     • Critical: {trad_stats.get('critical', 0)}")
        logger.info(f"     • High: {trad_stats.get('high', 0)}")
        logger.info(f"     • Medium: {trad_stats.get('medium', 0)}")
        
        # ===== PHASE 2: AI AGENT SCAN =====
        print("\n" + "="*70)
        print("🤖 PHASE 2: ANALYSE IA AVEC CLASSIFICATION OWASP")
        print("="*70)
        
        # Vérifier la clé API
        from config import GEMINI_API_KEY
        if not GEMINI_API_KEY or GEMINI_API_KEY == 'YOUR_GEMINI_API_KEY_HERE':
            logger.error("❌ Clé API Gemini non configurée!")
            logger.error("   Éditez le fichier .env et ajoutez: GEMINI_API_KEY=votre_clé")
            logger.info("\n⚠️  Scan AI ignoré, seul le scan traditionnel a été effectué.")
            ai_results = None
        else:
            try:
                # Utiliser AI Agent Scanner
                ai_agent = AIAgentScanner(str(project_path))
                ai_results = ai_agent.run_comprehensive_scan()
                
                ai_stats = ai_results.get('statistics', {})
                logger.info(f"✅ Analyse IA terminée:")
                logger.info(f"   - Fichiers analysés: {ai_stats.get('files_analyzed', 0)}")
                logger.info(f"   - Vulnérabilités: {ai_stats.get('total_vulnerabilities', 0)}")
                logger.info(f"     • Critical: {ai_stats.get('by_severity', {}).get('critical', 0)}")
                logger.info(f"     • High: {ai_stats.get('by_severity', {}).get('high', 0)}")
                logger.info(f"     • Medium: {ai_stats.get('by_severity', {}).get('medium', 0)}")
                logger.info(f"   - Score de sécurité: {ai_stats.get('security_score', 0)}/100")
                
            except Exception as e:
                logger.error(f"❌ Échec de l'analyse IA: {e}")
                ai_results = None
        
        # ===== PHASE 3: GÉNÉRATION DES RAPPORTS =====
        print("\n" + "="*70)
        print("📊 PHASE 3: GÉNÉRATION DES RAPPORTS")
        print("="*70)
        
        # Créer les résultats combinés
        combined_results = {
            'traditional_results': traditional_results,
            'ai_analysis_results': ai_results.get('ai_analysis_results', []) if ai_results else [],
            'combined_vulnerabilities': ai_results.get('combined_vulnerabilities', []) if ai_results else [],
            'statistics': ai_results.get('statistics', {}) if ai_results else trad_stats,
            'recommendations': ai_results.get('recommendations', []) if ai_results else []
        }
        
        # Générer rapport OWASP
        owasp_generator = OWASPReportGenerator()
        owasp_reports = owasp_generator.generate_owasp_report(combined_results)
        
        # Afficher les chemins des rapports
        print("\n✅ Rapports générés:")
        for format_type, path in owasp_reports.items():
            print(f"   📄 {format_type.upper()}: {path}")
        
        # ===== RÉSUMÉ FINAL =====
        duration = (datetime.now() - start_time).total_seconds()
        
        print("\n" + "="*70)
        print("✅ SCAN TERMINÉ")
        print("="*70)
        print(f"⏱️  Durée totale: {duration:.2f} secondes")
        print(f"📁 Rapports sauvegardés dans: {REPORTS_DIR}")
        print("="*70 + "\n")
        
        # Afficher les recommandations principales
        if combined_results.get('recommendations'):
            print("\n💡 RECOMMANDATIONS PRINCIPALES:")
            print("-" * 70)
            for i, rec in enumerate(combined_results['recommendations'][:5], 1):
                if isinstance(rec, dict):
                    print(f"{i}. [{rec.get('priority', 'MEDIUM')}] {rec.get('vulnerability_type', '')}")
                    print(f"   → {rec.get('recommendation', '')}")
                else:
                    print(f"{i}. {rec}")
            print("-" * 70)
        
        return combined_results
    
    except KeyboardInterrupt:
        logger.warning("\n⚠️  Scan interrompu par l'utilisateur")
        sys.exit(130)
    except Exception as e:
        logger.error(f"❌ Erreur fatale: {e}", exc_info=True)
        sys.exit(1)


def run_quick_scan():
    """
    Scan rapide (traditionnel uniquement)
    """
    print_banner()
    logger.info("⚡ Scan rapide (traditionnel uniquement)...")
    
    project_path = Path(DJANGO_PROJECT_PATH)
    if not project_path.exists():
        logger.error(f"❌ Projet introuvable: {project_path}")
        return
    
    scanner = TraditionalScanner(str(project_path))
    results = scanner.scan_project()
    
    stats = results.get('statistics', {})
    print(f"\n✅ Scan terminé:")
    print(f"   - Fichiers: {stats.get('files_scanned', 0)}")
    print(f"   - Vulnérabilités: {stats.get('vulnerabilities_found', 0)}")
    print(f"   - Critical: {stats.get('critical', 0)} | High: {stats.get('high', 0)}")
    
    return results


def main():
    """Point d'entrée principal"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='AI Security Scanner avec classification OWASP Top 10',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples:
  # Scan complet (traditionnel + IA + OWASP)
  python main_improved.py
  
  # Scan rapide (traditionnel uniquement)
  python main_improved.py --quick
  
  # Avec projet personnalisé
  python main_improved.py --path /chemin/projet
        """
    )
    
    parser.add_argument(
        '--quick',
        action='store_true',
        help='Scan rapide (traditionnel uniquement, sans IA)'
    )
    
    parser.add_argument(
        '--path',
        type=str,
        help='Chemin vers le projet Django (optionnel)'
    )
    
    args = parser.parse_args()
    
    # Mettre à jour le chemin si fourni
    if args.path:
        from config import DJANGO_PROJECT_PATH
        DJANGO_PROJECT_PATH = Path(args.path)
    
    # Lancer le scan approprié
    if args.quick:
        run_quick_scan()
    else:
        run_full_scan()


if __name__ == '__main__':
    main()