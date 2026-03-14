import requests
from bs4 import BeautifulSoup

def check_xss(url):
    # A common XSS payload to see if the script executes
    xss_payload = "<script>alert('XSS')</script>"
    
    # Simple logic: Send the payload and check if it's reflected in the response
    try:
        response = requests.get(url, params={'q': xss_payload}, timeout=5)
        soup = BeautifulSoup(response.text, 'html.parser')
        # Check if the payload is reflected in the HTML body without proper escaping
        if xss_payload in soup.body.get_text() if soup.body else soup.get_text():
            return True, "XSS Vulnerability detected! Payload reflected in response."
        return False, "No XSS detected."
    except Exception as e:
        return False, f"Error: {str(e)}"

def scan_target(url):
    # This function coordinates the scan
    is_vulnerable, message = check_xss(url)
    return {
        "url": url,
        "vulnerabilities": [{"type": "XSS", "status": is_vulnerable, "details": message}]
    }