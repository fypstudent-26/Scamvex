def calculate_final_risk(ml_probability, api_flags):
    """
    Combines the Machine Learning probability with API threat intelligence
    to generate a final risk score, boolean flag, and threat level string.
    """
    # 1. Convert raw ML probability (e.g., 0.854) to percentage (85.4)
    base_score = round(ml_probability * 100, 2)
    
    # 2. Check if ANY global database flagged the site
    # api_flags will look like: [1, 0, 0] or [0, 0, 0]
    is_api_flagged = any(flag == 1 for flag in api_flags)
    
    # 3. Multi-Layer Override Logic
    if is_api_flagged:
        final_score = max(base_score, 99.9)  # Force critical if API caught it
        is_phishing = True
        threat_level = "CRITICAL"
    else:
        final_score = base_score
        is_phishing = bool(final_score > 50)
        
        # Categorize the threat level based on the AI's confidence
        if final_score < 20:
            threat_level = "LOW"
        elif final_score < 50:
            threat_level = "MEDIUM"
        elif final_score < 85:
            threat_level = "HIGH"
        else:
            threat_level = "CRITICAL"
            
    return {
        "risk_percentage": final_score,
        "is_phishing": is_phishing,
        "threat_level": threat_level
    }