"""
quick_test_traditional.py
Test rapide du scanner traditionnel avec affichage hexadécimal
"""

from pathlib import Path
from traditionnel_security_scanner import TraditionalScanner
from Report_Generator import ReportGenerator
import os

def print_hex_banner():
    print("\n" + "═"*70)
    print("  [0x54455354] QUICK TRADITIONAL SCAN TEST")
    print("═"*70 + "\n")

def main():
    # Utiliser le projet actuel
    project_path = Path.cwd().parent
    
    print_hex_banner()
    print(f"[TARGET] Scanning: {project_path}\n")
    
    # Scanner
    scanner = TraditionalScanner(str(project_path))
    results = scanner.scan_project()
    
    stats = results['statistics']
    vulns = results['vulnerabilities']
    
    # Affichage hexadécimal
    print("\n[RESULTS_0x01]")
    print(f"  FILES_SCANNED: 0x{stats['files_scanned']:04X} ({stats['files_scanned']} files)")
    print(f"  VULNS_FOUND..: 0x{stats['vulnerabilities_found']:04X} ({stats['vulnerabilities_found']} issues)")
    print(f"    CRITICAL...: 0x{stats['critical']:02X}")
    print(f"    HIGH.......: 0x{stats['high']:02X}")
    print(f"    MEDIUM.....: 0x{stats['medium']:02X}")
    print(f"    LOW........: 0x{stats['low']:02X}")
    
    # Top 5 vulnérabilités
    print("\n[TOP_5_ISSUES]")
    for i, v in enumerate(vulns[:5], 1):
        sev = v.get('severity', 'LOW')
        sev_hex = {'CRITICAL': 'FF', 'HIGH': 'EE', 'MEDIUM': 'AA', 'LOW': '44'}.get(sev, '00')
        vtype = v.get('vulnerability_type', 'Unknown')[:30]
        file_name = Path(v.get('file_path', '')).name[:25]
        
        print(f"  [{i}] 0x{sev_hex} | {vtype:30s} | {file_name}")
    
    # Générer rapport HTML
    print("\n[GENERATING_REPORT]")
    generator = ReportGenerator()
    reports = generator.generate_traditional_report(results)
    
    print("✅ Reports generated:")
    for fmt, path in reports.items():
        print(f"   [{fmt.upper()}] {path}")
    
    # Proposer d'ouvrir le HTML
    html_path = reports.get('html')
    if html_path:
        print(f"\n💡 Open HTML report:")
        print(f"   {html_path}")
        
        try:
            response = input("\nOpen in browser? (y/N): ")
            if response.lower() in ['y', 'yes', 'o', 'oui']:
                import webbrowser
                webbrowser.open(str(html_path))
                print("✅ Opened in browser")
        except:
            pass
    
    print("\n" + "═"*70)
    print("  [0x444F4E45] TEST COMPLETE")
    print("═"*70 + "\n")

if __name__ == '__main__':
    main()