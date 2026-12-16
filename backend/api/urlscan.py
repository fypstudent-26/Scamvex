import os
import requests
from urllib.parse import urlparse
from dotenv import load_dotenv

load_dotenv()

def check_urlscan(url):
    """
    Searches urlscan.io to see if the domain has been reported as malicious recently.
    """
    api_key = os.getenv('URLSCAN_API_KEY')
    
    if not api_key or api_key == 'your_api_key_here':
        return {'urlscan_malicious_votes': 0}

    # URLScan searches by domain, so we extract the domain from the URL
    try:
        domain = urlparse(url).netloc
        if not domain:
            domain = url
    except Exception:
        domain = url

    api_url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}"
    
    headers = {
        'API-Key': api_key,
        'Content-Type': 'application/json'
    }

    try:
        response = requests.get(api_url, headers=headers, timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            # Check if any recent scans flagged this domain as malicious
            results = data.get('results', [])
            malicious_count = 0
            
            for scan in results:
                # urlscan.io uses a 'score' to determine maliciousness
                if scan.get('result', {}).get('score', 0) > 0:
                    malicious_count += 1
                    
            # If 1 or more scans say it's bad, we flag it
            if malicious_count > 0:
                return {'urlscan_malicious_votes': 1}
                
        return {'urlscan_malicious_votes': 0}
            
    except Exception as e:
        print(f"URLScan API Error: {e}")
        return {'urlscan_malicious_votes': 0}