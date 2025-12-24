"""
Real-time Security Monitoring Middleware
Monitors and blocks suspicious requests in real-time
"""

import re
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any
from django.utils.deprecation import MiddlewareMixin
from django.http import JsonResponse

from config import REPORTS_DIR

logger = logging.getLogger(__name__)


class RealTimeSecurityMonitor(MiddlewareMixin):
    """
    Real-time security monitoring middleware
    Detects and blocks malicious requests
    """
    
    # Threat patterns
    SQL_INJECTION_PATTERNS = [
        r"(\bor\b|\band\b).*=.*",
        r"union.*select",
        r"drop\s+table",
        r"insert\s+into",
        r"delete\s+from",
        r"--",
        r"'\s*or\s*'1'\s*=\s*'1",
    ]
    
    XSS_PATTERNS = [
        r"<script.*?>",
        r"javascript:",
        r"onerror\s*=",
        r"<iframe",
    ]
    
    PATH_TRAVERSAL_PATTERNS = [
        r"\.\./",
        r"\.\.\\",
        r"%2e%2e/",
    ]
    
    def __init__(self, get_response):
        super().__init__(get_response)
        self.incidents = []
        self.blocked_ips = set()
        self.request_counts = {}  # IP: count
        self.monitoring_enabled = True
        
        # Create monitoring report directory
        self.monitoring_dir = REPORTS_DIR / 'monitoring'
        self.monitoring_dir.mkdir(exist_ok=True)
        
        logger.info("🛡️ Real-time Security Monitor initialized")
    
    def process_request(self, request):
        """Monitor incoming request"""
        
        if not self.monitoring_enabled:
            return None
        
        client_ip = self._get_client_ip(request)
        
        # Check if IP is blocked
        if client_ip in self.blocked_ips:
            return self._block_request(
                request, 
                'IP_BLOCKED', 
                'Your IP has been blocked due to suspicious activity'
            )
        
        # Rate limiting check
        if self._check_rate_limit(client_ip):
            incident = self._log_incident(request, 'RATE_LIMIT_EXCEEDED', 'HIGH')
            return self._block_request(request, 'RATE_LIMIT', 'Too many requests')
        
        # Extract request data
        request_data = self._extract_request_data(request)
        
        # Check for threats
        threats = self._scan_for_threats(request_data)
        
        if threats:
            # Log incident
            incident = self._log_incident(request, threats[0]['type'], threats[0]['severity'])
            
            # Block critical threats
            if any(t['severity'] == 'CRITICAL' for t in threats):
                self._add_to_blocklist(client_ip)
                return self._block_request(
                    request, 
                    threats[0]['type'], 
                    'Security violation detected'
                )
            
            # Log high/medium threats but allow
            logger.warning(f"⚠️ Threat detected from {client_ip}: {threats[0]['type']}")
        
        # Continue processing
        return None
    
    def process_response(self, request, response):
        """Monitor outgoing response"""
        
        # Check for information disclosure
        if hasattr(response, 'content'):
            content = response.content.decode('utf-8', errors='ignore')
            
            # Check for exposed secrets
            if re.search(r'(password|secret|api_key)\s*[:=]\s*["\'][^"\']+["\']', content, re.IGNORECASE):
                logger.critical("🚨 Potential secret exposure in response!")
                incident = self._log_incident(
                    request, 
                    'SENSITIVE_DATA_EXPOSURE', 
                    'CRITICAL',
                    details='Possible secret in response body'
                )
        
        return response
    
    def _extract_request_data(self, request) -> Dict:
        """Extract data from request"""
        data = {
            'method': request.method,
            'path': request.path,
            'query_params': dict(request.GET.items()),
            'headers': {k: v for k, v in request.META.items() if k.startswith('HTTP_')},
            'body': {}
        }
        
        # Parse body
        if request.method in ['POST', 'PUT', 'PATCH']:
            try:
                if request.content_type == 'application/json' and request.body:
                    data['body'] = json.loads(request.body)
                else:
                    data['body'] = dict(request.POST.items())
            except:
                pass
        
        return data
    
    def _scan_for_threats(self, request_data: Dict) -> List[Dict]:
        """Scan request for security threats"""
        threats = []
        
        # Check all input sources
        all_inputs = []
        
        # Query parameters
        for key, value in request_data.get('query_params', {}).items():
            all_inputs.append(('query', key, str(value)))
        
        # Body data
        body = request_data.get('body', {})
        if isinstance(body, dict):
            for key, value in body.items():
                if isinstance(value, str):
                    all_inputs.append(('body', key, value))
        
        # Path
        all_inputs.append(('path', 'path', request_data.get('path', '')))
        
        # Scan each input
        for location, param, value in all_inputs:
            # SQL Injection
            if self._check_pattern(value, self.SQL_INJECTION_PATTERNS):
                threats.append({
                    'type': 'SQL_INJECTION',
                    'severity': 'CRITICAL',
                    'location': location,
                    'param': param,
                    'value': value[:100]
                })
            
            # XSS
            if self._check_pattern(value, self.XSS_PATTERNS):
                threats.append({
                    'type': 'XSS',
                    'severity': 'HIGH',
                    'location': location,
                    'param': param,
                    'value': value[:100]
                })
            
            # Path Traversal
            if self._check_pattern(value, self.PATH_TRAVERSAL_PATTERNS):
                threats.append({
                    'type': 'PATH_TRAVERSAL',
                    'severity': 'HIGH',
                    'location': location,
                    'param': param,
                    'value': value[:100]
                })
        
        return threats
    
    def _check_pattern(self, value: str, patterns: List[str]) -> bool:
        """Check if value matches any pattern"""
        value_lower = value.lower()
        return any(re.search(pattern, value_lower, re.IGNORECASE) for pattern in patterns)
    
    def _check_rate_limit(self, ip: str) -> bool:
        """Check if IP exceeds rate limit"""
        MAX_REQUESTS = 100  # per minute
        
        current_count = self.request_counts.get(ip, 0)
        self.request_counts[ip] = current_count + 1
        
        # Reset counts periodically (simple implementation)
        if len(self.request_counts) > 1000:
            self.request_counts.clear()
        
        return current_count > MAX_REQUESTS
    
    def _log_incident(self, request, threat_type: str, severity: str, details: str = '') -> Dict:
        """Log security incident"""
        incident = {
            'incident_id': f"MON-{datetime.now().strftime('%Y%m%d%H%M%S')}-{len(self.incidents)}",
            'timestamp': datetime.now().isoformat(),
            'ip': self._get_client_ip(request),
            'user': str(request.user) if hasattr(request, 'user') else 'Anonymous',
            'method': request.method,
            'path': request.path,
            'threat_type': threat_type,
            'severity': severity,
            'details': details,
            'user_agent': request.META.get('HTTP_USER_AGENT', ''),
            'blocked': False
        }
        
        self.incidents.append(incident)
        
        # Save incident to file
        self._save_incident(incident)
        
        # Log to logger
        log_msg = f"🚨 [{severity}] {threat_type} from {incident['ip']} on {request.path}"
        if severity == 'CRITICAL':
            logger.critical(log_msg)
        elif severity == 'HIGH':
            logger.error(log_msg)
        else:
            logger.warning(log_msg)
        
        return incident
    
    def _save_incident(self, incident: Dict):
        """Save incident to file"""
        date_str = datetime.now().strftime('%Y%m%d')
        incident_file = self.monitoring_dir / f'incidents_{date_str}.jsonl'
        
        with open(incident_file, 'a', encoding='utf-8') as f:
            f.write(json.dumps(incident) + '\n')
    
    def _block_request(self, request, reason: str, message: str) -> JsonResponse:
        """Block malicious request"""
        client_ip = self._get_client_ip(request)
        
        block_response = {
            'error': 'Security Violation',
            'message': message,
            'reason': reason,
            'incident_id': f"BLOCK-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            'timestamp': datetime.now().isoformat(),
            'blocked': True
        }
        
        logger.critical(f"🛑 BLOCKED REQUEST from {client_ip}: {reason}")
        
        # Log as incident
        incident = self._log_incident(request, reason, 'CRITICAL', 'Request blocked')
        incident['blocked'] = True
        
        return JsonResponse(block_response, status=403)
    
    def _add_to_blocklist(self, ip: str):
        """Add IP to blocklist"""
        self.blocked_ips.add(ip)
        logger.critical(f"🚫 IP {ip} added to blocklist")
        
        # Save blocklist
        blocklist_file = self.monitoring_dir / 'blocked_ips.txt'
        with open(blocklist_file, 'a') as f:
            f.write(f"{ip}\t{datetime.now().isoformat()}\n")
    
    def _get_client_ip(self, request) -> str:
        """Get client IP address"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0].strip()
        else:
            ip = request.META.get('REMOTE_ADDR', '0.0.0.0')
        return ip
    
    def generate_monitoring_report(self) -> Path:
        """Generate monitoring report"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        report_path = self.monitoring_dir / f'monitoring_report_{timestamp}.json'
        
        # Calculate statistics
        stats = {
            'total_incidents': len(self.incidents),
            'by_severity': {
                'CRITICAL': len([i for i in self.incidents if i['severity'] == 'CRITICAL']),
                'HIGH': len([i for i in self.incidents if i['severity'] == 'HIGH']),
                'MEDIUM': len([i for i in self.incidents if i['severity'] == 'MEDIUM']),
                'LOW': len([i for i in self.incidents if i['severity'] == 'LOW']),
            },
            'by_type': {},
            'blocked_count': len([i for i in self.incidents if i.get('blocked')]),
            'blocked_ips': list(self.blocked_ips),
            'top_attackers': self._get_top_attackers()
        }
        
        # Count by type
        for incident in self.incidents:
            threat_type = incident['threat_type']
            stats['by_type'][threat_type] = stats['by_type'].get(threat_type, 0) + 1
        
        report = {
            'report_type': 'MONITORING',
            'timestamp': datetime.now().isoformat(),
            'statistics': stats,
            'recent_incidents': self.incidents[-50:],  # Last 50 incidents
        }
        
        with open(report_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        logger.info(f"📊 Monitoring report saved: {report_path}")
        
        return report_path
    
    def _get_top_attackers(self) -> List[Dict]:
        """Get top attacking IPs"""
        ip_counts = {}
        for incident in self.incidents:
            ip = incident['ip']
            ip_counts[ip] = ip_counts.get(ip, 0) + 1
        
        top_attackers = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        
        return [{'ip': ip, 'count': count} for ip, count in top_attackers]


# Django settings.py configuration:
"""
# Add to MIDDLEWARE (near the top for security)
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'your_app.monitoring_middleware.RealTimeSecurityMonitor',  # Add here
    'django.contrib.sessions.middleware.SessionMiddleware',
    # ... other middleware
]

# Optional: Configure monitoring
SECURITY_MONITORING = {
    'ENABLED': True,
    'BLOCK_ON_CRITICAL': True,
    'RATE_LIMIT': 100,  # requests per minute
    'LOG_ALL_THREATS': True,
}
"""


if __name__ == '__main__':
    print("Real-time Security Monitoring Middleware")
    print("Add to Django MIDDLEWARE settings to enable")