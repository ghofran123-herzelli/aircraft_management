"""
Configuration file for Security Scanner
Stores API keys, paths, and scanner settings
"""

import os
import sys
from pathlib import Path

# ========== CHARGER .env (CRITIQUE!) ==========
from dotenv import load_dotenv

# Charger le fichier .env depuis le dossier du script
env_path = Path(__file__).parent / '.env'
if env_path.exists():
    load_dotenv(env_path)
    print(f"✅ .env chargé depuis {env_path}")
else:
    print(f"⚠️  .env non trouvé à {env_path}")

# ========== FIX WINDOWS ENCODING ==========
if sys.platform == 'win32':
    import codecs
    sys.stdout = codecs.getwriter('utf-8')(sys.stdout.buffer, 'strict')
    sys.stderr = codecs.getwriter('utf-8')(sys.stderr.buffer, 'strict')
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')

# ========== API CONFIGURATION ==========
GEMINI_API_KEY = os.getenv('GEMINI_API_KEY', 'AIzaSyBX82p2m1Fjsx6ITBekYlpXPghp0zswYC4')
GEMINI_MODEL = 'gemini-1.5-flash-latest'
GEMINI_API_URL = 'https://generativelanguage.googleapis.com/v1/models/'  # URL corrigée

# Validation API Key
if GEMINI_API_KEY and GEMINI_API_KEY != 'AIzaSyBX82p2m1Fjsx6ITBekYlpXPghp0zswYC4':
    print(f"✅ API Key chargée: {GEMINI_API_KEY[:20]}...")
else:
    print("❌ API Key non configurée dans .env")

# Alternative: OpenAI Configuration (if needed)
OPENAI_API_KEY = os.getenv('OPENAI_API_KEY', '')
OPENAI_MODEL = 'gpt-3.5-turbo'

# ========== PROJECT PATHS ==========
BASE_DIR = Path(__file__).resolve().parent

# CORRECTION : Utiliser le nom de variable correct sans chemin hardcodé
django_path_from_env = os.getenv('DJANGO_PROJECT_PATH')
if django_path_from_env:
    DJANGO_PROJECT_PATH = Path(django_path_from_env)
else:
    # Utiliser le chemin par défaut (parent du dossier scanner)
    DJANGO_PROJECT_PATH = BASE_DIR.parent

print(f"📁 Projet Django: {DJANGO_PROJECT_PATH}")

REPORTS_DIR = BASE_DIR / 'reports'
LOGS_DIR = BASE_DIR / 'logs'

# Create directories if they don't exist
REPORTS_DIR.mkdir(exist_ok=True)
LOGS_DIR.mkdir(exist_ok=True)

# ========== SCANNER SETTINGS ==========
SCANNER_CONFIG = {
    'traditional': {
        'enabled': True,
        'severity_threshold': 'LOW',
        'check_dependencies': True,
        'check_code_patterns': True,
    },
    'ai_agent': {
        'enabled': True,
        'model': GEMINI_MODEL,
        'max_tokens': 2048,
        'temperature': 0.1,
        'confidence_threshold': 0.7,
    },
    'llm_analyzer': {
        'enabled': True,
        'deep_analysis': True,
        'context_window': 4096,
        'batch_size': 5,
    }
}

# ========== VULNERABILITY PATTERNS ==========
VULNERABILITY_PATTERNS = {
    'sql_injection': [
        r'\.raw\(',
        r'\.extra\(',
        r'cursor\.execute\(',
        r'connection\.cursor\(',
        r'%s.*format',
        r'f".*{.*}.*".*execute',
    ],
    'xss': [
        r'mark_safe\(',
        r'\|safe',
        r'innerHTML',
        r'dangerouslySetInnerHTML',
    ],
    'csrf': [
        r'csrf_exempt',
        r'@csrf_exempt',
    ],
    'hardcoded_secrets': [
        r'password\s*=\s*["\'][^"\']+["\']',
        r'api_key\s*=\s*["\'][^"\']+["\']',
        r'secret\s*=\s*["\'][^"\']+["\']',
        r'token\s*=\s*["\'][^"\']+["\']',
    ],
    'insecure_deserialization': [
        r'pickle\.loads',
        r'yaml\.load\(',
        r'eval\(',
        r'exec\(',
    ],
    'path_traversal': [
        r'open\(.*\+',
        r'os\.path\.join\(.*request',
        r'\.\./',
    ],
}

# ========== OWASP TOP 10 CATEGORIES ==========
OWASP_CATEGORIES = {
    'A01': 'Broken Access Control',
    'A02': 'Cryptographic Failures',
    'A03': 'Injection',
    'A04': 'Insecure Design',
    'A05': 'Security Misconfiguration',
    'A06': 'Vulnerable and Outdated Components',
    'A07': 'Identification and Authentication Failures',
    'A08': 'Software and Data Integrity Failures',
    'A09': 'Security Logging and Monitoring Failures',
    'A10': 'Server-Side Request Forgery (SSRF)',
}

# ========== API SECURITY CHECKS ==========
API_SECURITY_CHECKS = {
    'authentication': [
        'missing_authentication',
        'weak_token_validation',
        'session_fixation',
    ],
    'authorization': [
        'missing_permission_checks',
        'insecure_direct_object_reference',
        'privilege_escalation',
    ],
    'input_validation': [
        'missing_input_validation',
        'type_confusion',
        'mass_assignment',
    ],
    'rate_limiting': [
        'no_rate_limiting',
        'weak_rate_limits',
    ],
}

# ========== SEVERITY LEVELS ==========
SEVERITY_LEVELS = {
    'CRITICAL': 4,
    'HIGH': 3,
    'MEDIUM': 2,
    'LOW': 1,
    'INFO': 0,
}

# ========== FILE EXTENSIONS TO SCAN ==========
SCAN_EXTENSIONS = [
    '.py',
    '.html',
    '.js',
    '.jsx',
    '.ts',
    '.tsx',
    '.json',
]

# ========== EXCLUDED DIRECTORIES ==========
EXCLUDED_DIRS = [
    'venv',
    'env',
    '__pycache__',
    '.git',
    'node_modules',
    'migrations',
    'static',
    'media',
]

# ========== LOGGING CONFIGURATION ==========
LOGGING_CONFIG = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'detailed': {
            'format': '%(asctime)s [%(levelname)s] %(name)s: %(message)s'
        },
    },
    'handlers': {
        'file': {
            'level': 'INFO',
            'class': 'logging.FileHandler',
            'filename': str(LOGS_DIR / 'scanner.log'),
            'formatter': 'detailed',
            'encoding': 'utf-8',
        },
        'console': {
            'level': 'INFO',
            'class': 'logging.StreamHandler',
            'formatter': 'detailed',
            'stream': sys.stdout,
        },
    },
    'root': {
        'level': 'INFO',
        'handlers': ['file', 'console'],
    },
}

# ========== VALIDATION AU DÉMARRAGE ==========
def validate_config():
    """Valide la configuration"""
    print("\n" + "="*60)
    print("🔍 VALIDATION DE LA CONFIGURATION")
    print("="*60)
    
    all_ok = True
    
    # Check API Key
    if GEMINI_API_KEY == 'AIzaSyBX82p2m1Fjsx6ITBekYlpXPghp0zswYC4':
        print("❌ API Key Gemini NON configurée")
        print("   → Éditez .env et ajoutez: GEMINI_API_KEY=votre_clé_réelle")
        all_ok = False
    else:
        print(f"✅ API Key: {GEMINI_API_KEY[:20]}...")
    
    # Check Django path
    if DJANGO_PROJECT_PATH.exists():
        print(f"✅ Projet Django: {DJANGO_PROJECT_PATH}")
    else:
        print(f"❌ Projet Django introuvable: {DJANGO_PROJECT_PATH}")
        all_ok = False
    
    # Check directories
    print(f"✅ Reports: {REPORTS_DIR}")
    print(f"✅ Logs: {LOGS_DIR}")
    
    print("="*60)
    
    if all_ok:
        print("🎉 Configuration OK !")
    else:
        print("⚠️  Configuration incomplète")
    
    print()
    return all_ok

if __name__ == '__main__':
    validate_config()