import os
import requests
import base64
from dotenv import load_dotenv

load_dotenv()

def check_virustotal(url):
    """
    Checks the URL against VirusTotal's database of 70+ antivirus engines.
    Uses a consensus threshold to prevent false positives on major sites.
    """
    api_key = os.getenv('VIRUSTOTAL_API_KEY')
    
    if not api_key or api_key == 'your_api_key_here':
        return {'virustotal_malicious_votes': 0}

    # VirusTotal v3 requires the URL to be Base64 encoded without the '=' padding at the end
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    
    headers = {
        "accept": "application/json",
        "x-apikey": api_key
    }

    try:
        response = requests.get(api_url, headers=headers, timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            
            # Combine the votes from all engines
            total_flags = malicious + suspicious
            
            # THE FIX: Consensus Threshold
            # Require at least 3 engines to flag it to avoid false positives on sites like YouTube
            if total_flags >= 3:
                return {'virustotal_malicious_votes': 1}
                
        return {'virustotal_malicious_votes': 0}
            
    except Exception as e:
        print(f"VirusTotal API Error: {e}")
        return {'virustotal_malicious_votes': 0}