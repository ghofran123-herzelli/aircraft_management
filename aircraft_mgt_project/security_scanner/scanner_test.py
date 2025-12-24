"""test_api.py"""
import requests
from config import GEMINI_API_KEY

def test_gemini_connection():
    """Tester la connexion à l'API Gemini"""
    models_url = "https://generativelanguage.googleapis.com/v1/models?key=" + GEMINI_API_KEY
    
    try:
        response = requests.get(models_url)
        if response.status_code == 200:
            models = response.json()
            print("✅ Connexion API réussie!")
            print("📋 Modèles disponibles:")
            for model in models.get('models', [])[:5]:
                print(f"  - {model['name']}")
        else:
            print(f"❌ Erreur {response.status_code}: {response.text}")
    except Exception as e:
        print(f"❌ Erreur de connexion: {e}")

if __name__ == '__main__':
    test_gemini_connection()