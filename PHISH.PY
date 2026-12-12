# import buit in tools 
import re 
from urllib.parse import urlparse



# create the inspections function 
def analyze_url(url):
    score = 0 
    reasons = []

    #break url in to parts 
    
    parsed = urlparse(url.strip())
    domain = parsed.netloc.lower()



# check 1 is it missing https 
    if parsed.scheme != 'https':
        score += 1
        reasons.append('uses insecure HTTP instead of HTTPS')


        # check 2 does it us an ip instead of a domain name 
    ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$" 
    if re.match(ip_pattern , domain):
        score += 3 
        reasons.append('uses raw ip addess instead of a domain name')

      # Check 3: Does it hide a redirect with an '@' symbol?
    if "@" in url:
        score += 3
        reasons.append("Contains '@' symbol (common redirect trick)")

    # check 4 are there to many subdomains 
    if domain.count('.') > 3:
        score += 2
        reasons.append('Exclusive subdomains deteched')

    # check 5 urgent login keyword check
    suspiciouos_words = ['login', "verify", "update", "secure", "account", "banking"]
    for word in url.lower():
        if url.lower():
            score +=1
            reasons.append(f"Contains high-risk keyword: '{word}'")
            break # only count this catogory once 


        # check suspcious top-level domain
        riskytlds = (".xyz", ".top", ".click", ".zip", ".tk")
        if domain.endswith(riskytlds):
            score +=2 
            reasons.append('uses high risk domain ending')

    return score, reasons
        
def get_risk_level(score):
    if score >= 4:
        return "HIGH RISK (Likely Phishing)"
    elif score >= 2:
        return "MEDIUM RISK (Investigate Further)"
    else:
        return "LOW RISK (Looks Normal)"


if __name__ == "__main__":
    sample_urls = [
        "https://campus.edu",
        "http://198.51.100",
        "https://account-update.xyz",
        "https://malicious-redirect.top",
        'https://www.google.com/search?q=blackened+fish+tacos&gs_ivs=1&sourceid=chrome'
    ]

    print("=== PHISHING LINK TRIAGE REPORT ===\n")
    for link in sample_urls:
        score, reasons = analyze_url(link)
        verdict = get_risk_level(score)
        print(f"URL: {link}")
        print(f"Verdict: {verdict} (Score: {score})")
        if reasons:
            for reason in reasons:
                print(f"  - {reason}")
        else:
            print("  - No obvious red flags found")
        print("-" * 45)
