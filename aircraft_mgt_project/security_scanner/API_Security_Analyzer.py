"""
API Security Analyzer
Specialized analyzer for Django REST Framework API security
"""

import re
import ast
import logging
from typing import List, Dict, Any, Optional
from pathlib import Path

logger = logging.getLogger(__name__)


class APISecurityAnalyzer:
    """
    Analyzes Django REST Framework APIs for security vulnerabilities
    """
    
    def __init__(self):
        self.vulnerabilities = []
    
    def analyze_viewset(self, code: str, file_path: str) -> Dict[str, Any]:
        """
        Analyze a Django REST Framework ViewSet
        """
        analysis = {
            'file_path': file_path,
            'viewsets_found': [],
            'vulnerabilities': [],
            'security_score': 100,
            'recommendations': []
        }
        
        # Extract ViewSet classes
        viewsets = self._extract_viewsets(code)
        analysis['viewsets_found'] = [vs['name'] for vs in viewsets]
        
        for viewset in viewsets:
            # Check authentication
            auth_vulns = self._check_authentication(viewset, file_path)
            analysis['vulnerabilities'].extend(auth_vulns)
            
            # Check permission classes
            perm_vulns = self._check_permissions(viewset, file_path)
            analysis['vulnerabilities'].extend(perm_vulns)
            
            # Check queryset filtering
            filter_vulns = self._check_queryset_filtering(viewset, file_path)
            analysis['vulnerabilities'].extend(filter_vulns)
            
            # Check input validation
            validation_vulns = self._check_input_validation(viewset, file_path)
            analysis['vulnerabilities'].extend(validation_vulns)
            
            # Check rate limiting
            rate_vulns = self._check_rate_limiting(viewset, file_path)
            analysis['vulnerabilities'].extend(rate_vulns)
        
        # Calculate security score
        analysis['security_score'] = self._calculate_api_security_score(
            analysis['vulnerabilities']
        )
        
        # Generate recommendations
        analysis['recommendations'] = self._generate_api_recommendations(
            analysis['vulnerabilities']
        )
        
        return analysis
    
    def _extract_viewsets(self, code: str) -> List[Dict[str, Any]]:
        """
        Extract ViewSet classes from code
        """
        viewsets = []
        
        try:
            tree = ast.parse(code)
            
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    # Check if it's a ViewSet
                    bases = [base.id if isinstance(base, ast.Name) else str(base) 
                            for base in node.bases]
                    
                    if any('ViewSet' in base for base in bases):
                        viewsets.append({
                            'name': node.name,
                            'line_number': node.lineno,
                            'bases': bases,
                            'methods': [m.name for m in node.body if isinstance(m, ast.FunctionDef)],
                            'node': node
                        })
        
        except SyntaxError as e:
            logger.error(f"Syntax error parsing code: {e}")
        
        return viewsets
    
    def _check_authentication(self, viewset: Dict, file_path: str) -> List[Dict[str, Any]]:
        """
        Check for authentication configuration
        """
        vulnerabilities = []
        code_lines = ast.get_source_segment(
            open(file_path).read() if Path(file_path).exists() else '', 
            viewset['node']
        ) or ''
        
        # Check for authentication_classes
        if 'authentication_classes' not in code_lines:
            vulnerabilities.append({
                'type': 'missing_authentication',
                'file_path': file_path,
                'line_number': viewset['line_number'],
                'code_snippet': f"class {viewset['name']}",
                'severity': 'HIGH',
                'description': f"ViewSet {viewset['name']} missing authentication_classes",
                'owasp_category': 'A07:2021-Identification and Authentication Failures',
                'cwe_id': 'CWE-306',
                'remediation': 'Add authentication_classes = [TokenAuthentication] or similar',
                'api_specific': True
            })
        
        # Check for weak authentication
        if 'AllowAny' in code_lines and 'permission_classes' in code_lines:
            vulnerabilities.append({
                'type': 'weak_authentication',
                'file_path': file_path,
                'line_number': viewset['line_number'],
                'code_snippet': 'permission_classes = [AllowAny]',
                'severity': 'MEDIUM',
                'description': 'AllowAny permission allows unauthenticated access',
                'owasp_category': 'A01:2021-Broken Access Control',
                'cwe_id': 'CWE-862',
                'remediation': 'Use IsAuthenticated or custom permission classes',
                'api_specific': True
            })
        
        return vulnerabilities
    
    def _check_permissions(self, viewset: Dict, file_path: str) -> List[Dict[str, Any]]:
        """
        Check for permission configuration
        """
        vulnerabilities = []
        code_lines = ast.get_source_segment(
            open(file_path).read() if Path(file_path).exists() else '', 
            viewset['node']
        ) or ''
        
        # Check for permission_classes
        if 'permission_classes' not in code_lines:
            vulnerabilities.append({
                'type': 'missing_permissions',
                'file_path': file_path,
                'line_number': viewset['line_number'],
                'code_snippet': f"class {viewset['name']}",
                'severity': 'HIGH',
                'description': f"ViewSet {viewset['name']} missing permission_classes",
                'owasp_category': 'A01:2021-Broken Access Control',
                'cwe_id': 'CWE-862',
                'remediation': 'Add permission_classes = [IsAuthenticated, ...] with appropriate permissions',
                'api_specific': True
            })
        
        return vulnerabilities
    
    def _check_queryset_filtering(self, viewset: Dict, file_path: str) -> List[Dict[str, Any]]:
        """
        Check for proper queryset filtering (IDOR prevention)
        """
        vulnerabilities = []
        
        # Check if get_queryset is overridden
        if 'get_queryset' not in viewset['methods']:
            vulnerabilities.append({
                'type': 'insecure_direct_object_reference',
                'file_path': file_path,
                'line_number': viewset['line_number'],
                'code_snippet': f"class {viewset['name']}",
                'severity': 'HIGH',
                'description': 'ViewSet not filtering queryset by user (IDOR vulnerability)',
                'owasp_category': 'A01:2021-Broken Access Control',
                'cwe_id': 'CWE-639',
                'remediation': 'Override get_queryset() to filter by request.user',
                'api_specific': True,
                'attack_scenario': 'Users can access objects belonging to other users'
            })
        
        return vulnerabilities
    
    def _check_input_validation(self, viewset: Dict, file_path: str) -> List[Dict[str, Any]]:
        """
        Check for input validation
        """
        vulnerabilities = []
        code_lines = ast.get_source_segment(
            open(file_path).read() if Path(file_path).exists() else '', 
            viewset['node']
        ) or ''
        
        # Check for serializer_class
        if 'serializer_class' not in code_lines and 'get_serializer_class' not in code_lines:
            vulnerabilities.append({
                'type': 'missing_input_validation',
                'file_path': file_path,
                'line_number': viewset['line_number'],
                'code_snippet': f"class {viewset['name']}",
                'severity': 'HIGH',
                'description': 'ViewSet missing serializer_class for input validation',
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-20',
                'remediation': 'Define serializer_class with proper field validation',
                'api_specific': True
            })
        
        # Check for custom actions without validation
        for method in viewset['methods']:
            if method.startswith('_'):
                continue
            if method not in ['list', 'retrieve', 'create', 'update', 'partial_update', 'destroy']:
                # Custom action - check if it validates input
                method_code = self._get_method_code(viewset['node'], method)
                if method_code and 'serializer' not in method_code.lower():
                    vulnerabilities.append({
                        'type': 'unvalidated_custom_action',
                        'file_path': file_path,
                        'line_number': viewset['line_number'],
                        'code_snippet': f"def {method}()",
                        'severity': 'MEDIUM',
                        'description': f'Custom action {method} may lack input validation',
                        'owasp_category': 'A03:2021-Injection',
                        'cwe_id': 'CWE-20',
                        'remediation': 'Use serializer to validate input in custom actions',
                        'api_specific': True
                    })
        
        return vulnerabilities
    
    def _check_rate_limiting(self, viewset: Dict, file_path: str) -> List[Dict[str, Any]]:
        """
        Check for rate limiting configuration
        """
        vulnerabilities = []
        code_lines = ast.get_source_segment(
            open(file_path).read() if Path(file_path).exists() else '', 
            viewset['node']
        ) or ''
        
        # Check for throttle_classes
        if 'throttle_classes' not in code_lines and 'throttle_scope' not in code_lines:
            vulnerabilities.append({
                'type': 'missing_rate_limiting',
                'file_path': file_path,
                'line_number': viewset['line_number'],
                'code_snippet': f"class {viewset['name']}",
                'severity': 'MEDIUM',
                'description': 'API endpoint missing rate limiting',
                'owasp_category': 'A05:2021-Security Misconfiguration',
                'cwe_id': 'CWE-770',
                'remediation': 'Add throttle_classes = [UserRateThrottle, AnonRateThrottle]',
                'api_specific': True,
                'attack_scenario': 'API can be abused with unlimited requests'
            })
        
        return vulnerabilities
    
    def _get_method_code(self, class_node: ast.ClassDef, method_name: str) -> Optional[str]:
        """
        Get source code of a specific method
        """
        for node in class_node.body:
            if isinstance(node, ast.FunctionDef) and node.name == method_name:
                try:
                    return ast.unparse(node)
                except:
                    return None
        return None
    
    def analyze_serializer(self, code: str, file_path: str) -> Dict[str, Any]:
        """
        Analyze a Django REST Framework Serializer
        """
        analysis = {
            'file_path': file_path,
            'serializers_found': [],
            'vulnerabilities': [],
            'recommendations': []
        }
        
        try:
            tree = ast.parse(code)
            
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    bases = [base.id if isinstance(base, ast.Name) else str(base) 
                            for base in node.bases]
                    
                    if any('Serializer' in base for base in bases):
                        serializer_name = node.name
                        analysis['serializers_found'].append(serializer_name)
                        
                        # Check for mass assignment
                        mass_assign_vulns = self._check_mass_assignment(
                            node, serializer_name, file_path
                        )
                        analysis['vulnerabilities'].extend(mass_assign_vulns)
                        
                        # Check for sensitive field exposure
                        exposure_vulns = self._check_sensitive_fields(
                            node, serializer_name, file_path
                        )
                        analysis['vulnerabilities'].extend(exposure_vulns)
        
        except SyntaxError as e:
            logger.error(f"Syntax error parsing serializer: {e}")
        
        return analysis
    
    def _check_mass_assignment(self, node: ast.ClassDef, name: str, 
                               file_path: str) -> List[Dict[str, Any]]:
        """
        Check for mass assignment vulnerabilities
        """
        vulnerabilities = []
        
        # Check for Meta.fields = '__all__'
        for item in node.body:
            if isinstance(item, ast.ClassDef) and item.name == 'Meta':
                for meta_item in item.body:
                    if isinstance(meta_item, ast.Assign):
                        for target in meta_item.targets:
                            if isinstance(target, ast.Name) and target.id == 'fields':
                                if isinstance(meta_item.value, ast.Constant):
                                    if meta_item.value.value == '__all__':
                                        vulnerabilities.append({
                                            'type': 'mass_assignment',
                                            'file_path': file_path,
                                            'line_number': item.lineno,
                                            'code_snippet': "fields = '__all__'",
                                            'severity': 'HIGH',
                                            'description': f'Serializer {name} uses fields="__all__" - mass assignment risk',
                                            'owasp_category': 'A04:2021-Insecure Design',
                                            'cwe_id': 'CWE-915',
                                            'remediation': 'Explicitly define allowed fields in Meta.fields',
                                            'api_specific': True
                                        })
        
        return vulnerabilities
    
    def _check_sensitive_fields(self, node: ast.ClassDef, name: str,
                                file_path: str) -> List[Dict[str, Any]]:
        """
        Check for exposure of sensitive fields
        """
        vulnerabilities = []
        sensitive_field_names = ['password', 'secret', 'token', 'api_key', 'private_key']
        
        # Check all field definitions
        for item in node.body:
            if isinstance(item, ast.Assign):
                for target in item.targets:
                    if isinstance(target, ast.Name):
                        field_name = target.id.lower()
                        if any(sensitive in field_name for sensitive in sensitive_field_names):
                            # Check if field has write_only=True
                            if isinstance(item.value, ast.Call):
                                has_write_only = any(
                                    kw.arg == 'write_only' and 
                                    isinstance(kw.value, ast.Constant) and 
                                    kw.value.value is True
                                    for kw in item.value.keywords
                                )
                                
                                if not has_write_only:
                                    vulnerabilities.append({
                                        'type': 'sensitive_data_exposure',
                                        'file_path': file_path,
                                        'line_number': item.lineno,
                                        'code_snippet': f'{target.id} field',
                                        'severity': 'HIGH',
                                        'description': f'Sensitive field {target.id} in {name} may be exposed in responses',
                                        'owasp_category': 'A02:2021-Cryptographic Failures',
                                        'cwe_id': 'CWE-200',
                                        'remediation': f'Add write_only=True to {target.id} field',
                                        'api_specific': True
                                    })
        
        return vulnerabilities
    
    def _calculate_api_security_score(self, vulnerabilities: List[Dict]) -> float:
        """
        Calculate API security score
        """
        if not vulnerabilities:
            return 100.0
        
        weights = {'CRITICAL': 20, 'HIGH': 10, 'MEDIUM': 5, 'LOW': 2}
        penalty = sum(weights.get(v.get('severity', 'LOW'), 2) for v in vulnerabilities)
        
        score = max(0, 100 - penalty)
        return round(score, 2)
    
    def _generate_api_recommendations(self, vulnerabilities: List[Dict]) -> List[str]:
        """
        Generate API-specific recommendations
        """
        recommendations = []
        
        vuln_types = set(v.get('type') for v in vulnerabilities)
        
        if 'missing_authentication' in vuln_types:
            recommendations.append("Add authentication_classes to all ViewSets")
        
        if 'missing_permissions' in vuln_types:
            recommendations.append("Configure permission_classes for proper access control")
        
        if 'insecure_direct_object_reference' in vuln_types:
            recommendations.append("Override get_queryset() to filter by user")
        
        if 'mass_assignment' in vuln_types:
            recommendations.append("Explicitly define serializer fields instead of using '__all__'")
        
        if 'missing_rate_limiting' in vuln_types:
            recommendations.append("Configure throttle classes to prevent API abuse")
        
        return recommendations


if __name__ == '__main__':
    # Test the analyzer
    test_viewset = """
class UserViewSet(viewsets.ModelViewSet):
    queryset = User.objects.all()
    serializer_class = UserSerializer
    
    @action(detail=False, methods=['POST'])
    def custom_action(self, request):
        # No input validation here
        data = request.data
        return Response(data)
"""
    
    analyzer = APISecurityAnalyzer()
    results = analyzer.analyze_viewset(test_viewset, 'views.py')
    
    print(f"Security Score: {results['security_score']}")
    print(f"\nVulnerabilities found: {len(results['vulnerabilities'])}")
    
    for vuln in results['vulnerabilities']:
        print(f"\n- {vuln['type']} ({vuln['severity']})")
        print(f"  {vuln['description']}")