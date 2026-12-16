import requests

def check_phishtank(url):
    """
    Checks the URL against the PhishTank database.
    Returns 1 if the site is in their active phishing database, 0 otherwise.
    """
    api_url = "https://checkurl.phishtank.com/checkurl/"
    
    payload = {
        "url": url,
        "format": "json"
    }
    
    headers = {
        # PhishTank requires a User-Agent so they don't block the request
        'User-Agent': 'scamvex-ai' 
    }

    try:
        response = requests.post(api_url, data=payload, headers=headers, timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            # If the URL is in the database AND marked as a valid phish
            if data.get('results', {}).get('in_database') and data.get('results', {}).get('valid'):
                return {'is_phishtank_flagged': 1}
        
        return {'is_phishtank_flagged': 0}
            
    except Exception as e:
        print(f"PhishTank API Error: {e}")
        return {'is_phishtank_flagged': 0}