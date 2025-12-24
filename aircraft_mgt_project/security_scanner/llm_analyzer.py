"""
llm_analyzer.py - Version COMPLÈTE
Analyseur de sécurité utilisant l'API Google Gemini
"""

import json
import logging
import requests
from typing import Dict, List, Any
from datetime import datetime

from config import GEMINI_API_KEY, GEMINI_MODEL, OWASP_CATEGORIES

logger = logging.getLogger(__name__)


class LLMAnalyzer:
    """
    Analyseur de sécurité utilisant Google Gemini
    """
    
    def __init__(self, api_key: str = GEMINI_API_KEY):
        self.api_key = api_key
        self.model = GEMINI_MODEL
        
        # URL de l'API Gemini
        self.api_url = f"https://generativelanguage.googleapis.com/v1/models/{self.model}:generateContent"
        
        if not self.api_key or self.api_key == 'YOUR_GEMINI_API_KEY_HERE':
            logger.error("❌ Gemini API key NOT configured!")
            raise ValueError("API key required for AI analysis")
        
        logger.info(f"✅ LLM Analyzer initialized with {self.model}")
        logger.info(f"🌐 API URL: {self.api_url}")
    
    def analyze_code(self, code: str, file_path: str, context: str = '') -> Dict[str, Any]:
        """
        Analyse approfondie d'un fichier de code
        """
        prompt = self._build_code_analysis_prompt(code, file_path, context)
        
        try:
            response = self._call_gemini_api(prompt)
            analysis = self._parse_analysis_response(response, file_path)
            return analysis
        except Exception as e:
            logger.error(f"❌ Error analyzing code: {e}")
            return {
                'file_path': file_path,
                'error': str(e),
                'vulnerabilities': [],
                'security_score': 0
            }
    
    def analyze_api_endpoint(self, endpoint_code: str, endpoint_path: str) -> Dict[str, Any]:
        """
        Analyse spécifique pour un endpoint API
        """
        prompt = self._build_api_analysis_prompt(endpoint_code, endpoint_path)
        
        try:
            response = self._call_gemini_api(prompt)
            analysis = self._parse_analysis_response(response, endpoint_path)
            return analysis
        except Exception as e:
            logger.error(f"❌ Error analyzing API endpoint: {e}")
            return {
                'file_path': endpoint_path,
                'error': str(e),
                'vulnerabilities': [],
                'security_score': 0
            }
    
    def _build_code_analysis_prompt(self, code: str, file_path: str, context: str) -> str:
        """
        Construit le prompt pour l'analyse de code
        """
        return f"""You are a security expert analyzing Django/Python code for vulnerabilities.

**File Context:**
- File: {file_path}
- Type: {context}

**Code to Analyze:**
```python
{code[:8000]}  # Limite à 8000 caractères
```

**Your Task:**
Perform a comprehensive security analysis and identify ALL vulnerabilities following OWASP Top 10 2021.

**Response Format (JSON ONLY, NO MARKDOWN):**
{{
  "vulnerabilities": [
    {{
      "type": "vulnerability_type",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "line_number": 0,
      "code_snippet": "problematic code",
      "description": "Clear description of the security issue",
      "owasp_category": "A01:2021-Broken Access Control",
      "cwe_id": "CWE-XXX",
      "remediation": "How to fix this issue",
      "confidence": 0.9
    }}
  ],
  "security_score": 85,
  "recommendations": ["recommendation 1", "recommendation 2"]
}}

**Focus on:**
1. SQL Injection (raw queries, string formatting)
2. XSS (mark_safe, |safe, innerHTML)
3. CSRF issues (@csrf_exempt)
4. Authentication/Authorization flaws
5. Hardcoded secrets (passwords, API keys, tokens)
6. Insecure deserialization (pickle, eval, exec)
7. Path traversal vulnerabilities
8. Missing input validation
9. Insecure configurations
10. API security issues (missing auth, permissions)

**IMPORTANT:** Respond ONLY with valid JSON, no markdown backticks or explanations."""
    
    def _build_api_analysis_prompt(self, endpoint_code: str, endpoint_path: str) -> str:
        """
        Construit le prompt pour l'analyse d'API
        """
        return f"""You are a security expert analyzing Django REST Framework API endpoints.

**Endpoint:** {endpoint_path}

**Code:**
```python
{endpoint_code[:6000]}
```

**Your Task:**
Analyze this API endpoint for security vulnerabilities, specifically:

1. **Authentication:** Missing or weak authentication
2. **Authorization:** Missing permission checks, IDOR vulnerabilities
3. **Input Validation:** Missing serializer validation, mass assignment
4. **Rate Limiting:** Missing throttle classes
5. **Data Exposure:** Sensitive data in responses

**Response Format (JSON ONLY):**
{{
  "vulnerabilities": [
    {{
      "type": "vulnerability_type",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "description": "Issue description",
      "owasp_category": "A01:2021-Broken Access Control",
      "cwe_id": "CWE-XXX",
      "remediation": "Fix suggestion",
      "confidence": 0.9
    }}
  ],
  "security_score": 75,
  "api_specific_issues": ["issue1", "issue2"]
}}

Respond ONLY with valid JSON."""
    
    def _call_gemini_api(self, prompt: str, temperature: float = 0.1) -> str:
        """
        Appel à l'API Gemini
        """
        url = f"{self.api_url}?key={self.api_key}"
        
        payload = {
            "contents": [{
                "parts": [{"text": prompt}]
            }],
            "generationConfig": {
                "temperature": temperature,
                "maxOutputTokens": 4096,
                "topP": 0.95,
                "topK": 40
            }
        }
        
        logger.debug("🌐 Calling Gemini API...")
        
        try:
            response = requests.post(url, json=payload, timeout=90)
            
            # Si erreur 404, essayer URL alternative
            if response.status_code == 404:
                alt_url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent?key={self.api_key}"
                logger.warning("⚠️  Trying alternative URL...")
                response = requests.post(alt_url, json=payload, timeout=90)
            
            if response.status_code != 200:
                error_msg = f"Gemini API error {response.status_code}: {response.text[:300]}"
                logger.error(error_msg)
                raise Exception(error_msg)
            
            result = response.json()
            
            if 'candidates' in result and result['candidates']:
                text = result['candidates'][0]['content']['parts'][0]['text']
                logger.debug(f"✅ Response received: {len(text)} chars")
                return text
            else:
                raise Exception(f"No valid response from Gemini: {result}")
                
        except requests.exceptions.RequestException as e:
            logger.error(f"❌ Network error: {e}")
            raise Exception(f"Network error: {e}")
    
    def _parse_analysis_response(self, response: str, file_path: str) -> Dict[str, Any]:
        """
        Parse la réponse JSON de Gemini
        """
        try:
            # Nettoyer la réponse (enlever markdown si présent)
            clean_response = response.strip()
            
            # Enlever les backticks markdown
            if clean_response.startswith('```'):
                lines = clean_response.split('\n')
                # Enlever première et dernière ligne
                clean_response = '\n'.join(lines[1:-1])
            
            # Parser le JSON
            data = json.loads(clean_response)
            
            # Ajouter le file_path à chaque vulnérabilité
            if 'vulnerabilities' in data:
                for vuln in data['vulnerabilities']:
                    if 'file_path' not in vuln:
                        vuln['file_path'] = file_path
                    if 'source' not in vuln:
                        vuln['source'] = 'ai_agent'
            
            # S'assurer que les champs obligatoires existent
            if 'vulnerabilities' not in data:
                data['vulnerabilities'] = []
            if 'security_score' not in data:
                data['security_score'] = 0
            if 'recommendations' not in data:
                data['recommendations'] = []
            
            data['file_path'] = file_path
            
            return data
            
        except json.JSONDecodeError as e:
            logger.error(f"❌ Failed to parse JSON response: {e}")
            logger.debug(f"Response was: {response[:500]}")
            
            # Retourner une structure vide en cas d'erreur
            return {
                'file_path': file_path,
                'vulnerabilities': [],
                'security_score': 0,
                'recommendations': [],
                'parse_error': str(e)
            }
    
    def analyze_django_settings(self, settings_code: str) -> Dict[str, Any]:
        """
        Analyse spécifique pour les fichiers settings.py
        """
        prompt = f"""Analyze this Django settings.py file for security issues:

```python
{settings_code[:8000]}
```

Focus on:
- DEBUG = True in production
- Hardcoded SECRET_KEY
- Weak ALLOWED_HOSTS configuration
- Missing security middleware
- Insecure CORS settings
- Missing CSRF protection
- Weak password validators
- Insecure session settings

Respond with JSON only:
{{
  "vulnerabilities": [...],
  "security_score": 0-100,
  "critical_issues": ["issue1", "issue2"]
}}"""
        
        try:
            response = self._call_gemini_api(prompt)
            return self._parse_analysis_response(response, "settings.py")
        except Exception as e:
            logger.error(f"Error analyzing settings: {e}")
            return {
                'vulnerabilities': [],
                'security_score': 0,
                'critical_issues': []
            }
    
    def batch_analyze(self, code_files: List[Dict[str, str]]) -> List[Dict[str, Any]]:
        """
        Analyse multiple files en batch
        """
        results = []
        
        for file_info in code_files:
            code = file_info.get('code', '')
            file_path = file_info.get('path', 'unknown')
            context = file_info.get('context', '')
            
            logger.info(f"Analyzing: {file_path}")
            
            try:
                analysis = self.analyze_code(code, file_path, context)
                results.append(analysis)
            except Exception as e:
                logger.error(f"Failed to analyze {file_path}: {e}")
                results.append({
                    'file_path': file_path,
                    'error': str(e),
                    'vulnerabilities': []
                })
        
        return results


# Test rapide
if __name__ == '__main__':
    print("LLM Analyzer - Google Gemini")
    print("="*60)
    
    try:
        analyzer = LLMAnalyzer()
        print("✅ Analyzer initialized successfully")
        
        # Test avec un code simple
        test_code = """
def get_user(request, user_id):
    # Vulnérabilité SQL Injection
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    return cursor.fetchone()
"""
        
        print("\n🔍 Testing analysis...")
        result = analyzer.analyze_code(test_code, "test.py", "Django view")
        
        print(f"\n✅ Analysis completed:")
        print(f"   - Vulnerabilities found: {len(result.get('vulnerabilities', []))}")
        print(f"   - Security score: {result.get('security_score', 0)}/100")
        
        if result.get('vulnerabilities'):
            print("\n📋 Vulnerabilities:")
            for vuln in result['vulnerabilities']:
                print(f"   - [{vuln.get('severity')}] {vuln.get('type')}")
        
    except Exception as e:
        print(f"❌ Error: {e}")