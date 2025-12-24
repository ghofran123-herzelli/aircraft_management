"""
AI Agent Security Scanner
Orchestrates intelligent security scanning using LLM and traditional methods
"""

import logging
from pathlib import Path
from typing import Dict, List, Any
from datetime import datetime
import json

from llm_analyzer import LLMAnalyzer
from traditionnel_security_scanner import TraditionalScanner
from config import (
    DJANGO_PROJECT_PATH,
    SCAN_EXTENSIONS,
    EXCLUDED_DIRS,
    SCANNER_CONFIG
)

logger = logging.getLogger(__name__)


class AIAgentScanner:
    """
    Intelligent AI agent that orchestrates security scanning
    Combines traditional scanning with LLM-based deep analysis
    """
    
    def __init__(self, project_path: str = None):
        self.project_path = Path(project_path or DJANGO_PROJECT_PATH)
        self.llm_analyzer = LLMAnalyzer()
        self.traditional_scanner = TraditionalScanner(self.project_path)
        
        self.scan_results = {
            'project_path': str(self.project_path),
            'scan_started': datetime.now().isoformat(),
            'traditional_results': {},
            'ai_analysis_results': [],
            'combined_vulnerabilities': [],
            'statistics': {},
            'recommendations': []
        }
    
    def run_comprehensive_scan(self) -> Dict[str, Any]:
        """
        Run comprehensive security scan combining all methods
        """
        logger.info("=" * 60)
        logger.info("Starting AI Agent Comprehensive Security Scan")
        logger.info("=" * 60)
        
        start_time = datetime.now()
        
        # Phase 1: Traditional scanning
        if SCANNER_CONFIG['traditional']['enabled']:
            logger.info("\n[Phase 1] Running traditional security scan...")
            self.scan_results['traditional_results'] = self.traditional_scanner.scan_project()
        
        # Phase 2: AI-powered deep analysis
        if SCANNER_CONFIG['ai_agent']['enabled']:
            logger.info("\n[Phase 2] Running AI-powered deep analysis...")
            self._run_ai_analysis()
        
        # Phase 3: API endpoint analysis
        logger.info("\n[Phase 3] Analyzing API endpoints...")
        self._analyze_api_endpoints()
        
        # Phase 4: Combine and deduplicate results
        logger.info("\n[Phase 4] Combining and analyzing results...")
        self._combine_results()
        
        # Phase 5: Generate recommendations
        logger.info("\n[Phase 5] Generating recommendations...")
        self._generate_recommendations()
        
        # Calculate statistics
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        
        self.scan_results['scan_completed'] = end_time.isoformat()
        self.scan_results['total_duration_seconds'] = duration
        self.scan_results['statistics'] = self._calculate_statistics()
        
        logger.info("\n" + "=" * 60)
        logger.info(f"Scan completed in {duration:.2f} seconds")
        logger.info(f"Total vulnerabilities found: {len(self.scan_results['combined_vulnerabilities'])}")
        logger.info("=" * 60)
        
        return self.scan_results
    
    def _run_ai_analysis(self):
        """
        Run AI-powered analysis on critical files
        """
        # Identify critical files for deep analysis
        critical_files = self._identify_critical_files()
        
        logger.info(f"Selected {len(critical_files)} critical files for AI analysis")
        
        for file_info in critical_files:
            try:
                logger.info(f"AI analyzing: {file_info['path']}")
                
                with open(file_info['path'], 'r', encoding='utf-8') as f:
                    code = f.read()
                
                # Skip empty or very large files
                if len(code) < 10 or len(code) > 50000:
                    continue
                
                analysis = self.llm_analyzer.analyze_code(
                    code=code,
                    file_path=str(file_info['path']),
                    context=file_info.get('context', '')
                )
                
                self.scan_results['ai_analysis_results'].append(analysis)
            
            except Exception as e:
                logger.error(f"Error analyzing {file_info['path']}: {e}")
    
    def _identify_critical_files(self) -> List[Dict[str, Any]]:
        """
        Identify critical files that need deep AI analysis
        """
        critical_patterns = [
            'views.py',
            'urls.py',
            'models.py',
            'serializers.py',
            'settings.py',
            'admin.py',
            'forms.py',
            'authentication.py',
            'permissions.py',
            'middleware.py'
        ]
        
        critical_files = []
        
        for file_path in self.project_path.rglob('*.py'):
            # Skip excluded directories
            if any(excluded in str(file_path) for excluded in EXCLUDED_DIRS):
                continue
            
            # Check if file matches critical patterns
            if any(pattern in file_path.name for pattern in critical_patterns):
                context = self._get_file_context(file_path)
                critical_files.append({
                    'path': file_path,
                    'name': file_path.name,
                    'context': context
                })
        
        return critical_files
    
    def _get_file_context(self, file_path: Path) -> str:
        """
        Get context information about a file
        """
        if 'views' in file_path.name:
            return 'Django views - handles HTTP requests and responses'
        elif 'models' in file_path.name:
            return 'Django models - database schema and ORM'
        elif 'serializers' in file_path.name:
            return 'DRF serializers - API data transformation'
        elif 'settings' in file_path.name:
            return 'Django settings - configuration and security settings'
        elif 'urls' in file_path.name:
            return 'URL routing - defines API endpoints'
        else:
            return f'Django application file: {file_path.name}'
    
    def _analyze_api_endpoints(self):
        """
        Specialized analysis for API endpoints
        """
        # Find views.py and urls.py files
        view_files = list(self.project_path.rglob('views.py'))
        
        for view_file in view_files:
            if any(excluded in str(view_file) for excluded in EXCLUDED_DIRS):
                continue
            
            try:
                with open(view_file, 'r', encoding='utf-8') as f:
                    code = f.read()
                
                # Extract API endpoint functions/classes
                endpoints = self._extract_api_endpoints(code, view_file)
                
                for endpoint in endpoints:
                    logger.info(f"Analyzing API endpoint: {endpoint['name']}")
                    
                    analysis = self.llm_analyzer.analyze_api_endpoint(
                        endpoint_code=endpoint['code'],
                        endpoint_path=f"{view_file}::{endpoint['name']}"
                    )
                    
                    analysis['endpoint_type'] = 'api'
                    self.scan_results['ai_analysis_results'].append(analysis)
            
            except Exception as e:
                logger.error(f"Error analyzing API endpoints in {view_file}: {e}")
    
    def _extract_api_endpoints(self, code: str, file_path: Path) -> List[Dict[str, str]]:
        """
        Extract API endpoint functions and ViewSets from code
        """
        endpoints = []
        lines = code.split('\n')
        
        current_function = []
        function_name = None
        in_function = False
        indent_level = 0
        
        for line in lines:
            # Detect function/method definitions
            if 'def ' in line and ('request' in line or 'self' in line):
                if current_function and function_name:
                    endpoints.append({
                        'name': function_name,
                        'code': '\n'.join(current_function)
                    })
                
                function_name = line.split('def ')[1].split('(')[0].strip()
                current_function = [line]
                in_function = True
                indent_level = len(line) - len(line.lstrip())
            
            elif in_function:
                current_line_indent = len(line) - len(line.lstrip())
                
                # Continue if still in function
                if line.strip() and current_line_indent > indent_level:
                    current_function.append(line)
                elif line.strip() and current_line_indent <= indent_level:
                    # Function ended
                    if function_name:
                        endpoints.append({
                            'name': function_name,
                            'code': '\n'.join(current_function)
                        })
                    in_function = False
                    current_function = []
                    function_name = None
        
        # Add last function
        if current_function and function_name:
            endpoints.append({
                'name': function_name,
                'code': '\n'.join(current_function)
            })
        
        return endpoints[:10]  # Limit to first 10 endpoints
    
    def _combine_results(self):
        """
        Combine traditional and AI analysis results
        """
        combined = []
        
        # Add traditional scan results
        if 'vulnerabilities' in self.scan_results.get('traditional_results', {}):
            for vuln in self.scan_results['traditional_results']['vulnerabilities']:
                vuln['source'] = 'traditional'
                combined.append(vuln)
        
        # Add AI analysis results
        for analysis in self.scan_results['ai_analysis_results']:
            if 'vulnerabilities' in analysis:
                for vuln in analysis['vulnerabilities']:
                    vuln['source'] = 'ai_agent'
                    vuln['file_path'] = analysis.get('file_path', 'unknown')
                    vuln['ai_confidence'] = vuln.get('confidence', 0.8)
                    combined.append(vuln)
        
        # Deduplicate similar vulnerabilities
        self.scan_results['combined_vulnerabilities'] = self._deduplicate_vulnerabilities(combined)
    
    def _deduplicate_vulnerabilities(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """
        Remove duplicate vulnerabilities
        """
        unique_vulns = []
        seen = set()
        
        for vuln in vulnerabilities:
            # Create unique key
            key = (
                vuln.get('file_path', ''),
                vuln.get('vulnerability_type', vuln.get('type', '')),
                vuln.get('line_number', 0)
            )
            
            if key not in seen:
                seen.add(key)
                unique_vulns.append(vuln)
        
        # Sort by severity
        severity_order = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'INFO': 0}
        unique_vulns.sort(
            key=lambda v: severity_order.get(v.get('severity', 'LOW'), 0),
            reverse=True
        )
        
        return unique_vulns
    
    def _calculate_statistics(self) -> Dict[str, Any]:
        """
        Calculate comprehensive statistics
        """
        vulns = self.scan_results['combined_vulnerabilities']
        
        stats = {
            'total_vulnerabilities': len(vulns),
            'by_severity': {
                'critical': len([v for v in vulns if v.get('severity') == 'CRITICAL']),
                'high': len([v for v in vulns if v.get('severity') == 'HIGH']),
                'medium': len([v for v in vulns if v.get('severity') == 'MEDIUM']),
                'low': len([v for v in vulns if v.get('severity') == 'LOW']),
            },
            'by_source': {
                'traditional': len([v for v in vulns if v.get('source') == 'traditional']),
                'ai_agent': len([v for v in vulns if v.get('source') == 'ai_agent']),
            },
            'files_analyzed': len(set(v.get('file_path') for v in vulns)),
            'security_score': self._calculate_security_score(vulns)
        }
        
        return stats
    
    def _calculate_security_score(self, vulnerabilities: List[Dict]) -> float:
        """
        Calculate overall security score (0-100)
        """
        if not vulnerabilities:
            return 100.0
        
        # Penalty weights
        weights = {
            'CRITICAL': 25,
            'HIGH': 10,
            'MEDIUM': 3,
            'LOW': 1
        }
        
        total_penalty = sum(
            weights.get(v.get('severity', 'LOW'), 1)
            for v in vulnerabilities
        )
        
        # Calculate score
        score = max(0, 100 - total_penalty)
        return round(score, 2)
    
    def _generate_recommendations(self):
        """
        Generate prioritized security recommendations
        """
        vulns = self.scan_results['combined_vulnerabilities']
        
        # Group by type
        vuln_types = {}
        for vuln in vulns:
            vtype = vuln.get('vulnerability_type', vuln.get('type', 'unknown'))
            if vtype not in vuln_types:
                vuln_types[vtype] = []
            vuln_types[vtype].append(vuln)
        
        recommendations = []
        
        # Generate recommendations for each type
        for vtype, vlist in sorted(vuln_types.items(), key=lambda x: len(x[1]), reverse=True):
            severity_counts = {}
            for v in vlist:
                sev = v.get('severity', 'LOW')
                severity_counts[sev] = severity_counts.get(sev, 0) + 1
            
            rec = {
                'vulnerability_type': vtype,
                'occurrences': len(vlist),
                'severity_distribution': severity_counts,
                'priority': 'HIGH' if any(v.get('severity') == 'CRITICAL' for v in vlist) else 'MEDIUM',
                'recommendation': self._get_type_recommendation(vtype),
                'affected_files': list(set(v.get('file_path') for v in vlist))
            }
            
            recommendations.append(rec)
        
        self.scan_results['recommendations'] = recommendations


    def _get_type_recommendation(self, vuln_type: str) -> str:
        """
        Get recommendation for vulnerability type
        """
        recommendations = {
            'sql_injection': 'Use Django ORM exclusively. Avoid raw SQL queries.',
            'xss': 'Remove mark_safe() and |safe filters. Enable template auto-escaping.',
            'csrf': 'Remove @csrf_exempt decorators. Enable CSRF middleware.',
            'hardcoded_secrets': 'Move all secrets to environment variables.',
            'insecure_deserialization': 'Use JSON instead of pickle. Validate all inputs.',
            'path_traversal': 'Validate file paths. Use os.path.abspath().',
            'missing_authentication': 'Add authentication decorators to all sensitive views.',
            'weak_token_validation': 'Use Django REST Framework token authentication.',
        }
        
        return recommendations.get(vuln_type, 'Review and fix according to security best practices')


if __name__ == '__main__':
    from config import LOGGING_CONFIG
    import logging.config
    
    logging.config.dictConfig(LOGGING_CONFIG)
    
    agent = AIAgentScanner()
    results = agent.run_comprehensive_scan()
    
    print("\n" + "=" * 60)
    print("SCAN RESULTS SUMMARY")
    print("=" * 60)
    print(json.dumps(results['statistics'], indent=2))