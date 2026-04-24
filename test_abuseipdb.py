import requests
import socket

def get_ip(domain):
    """Get IP address from domain name"""
    try:
        ip = socket.gethostbyname(domain)
        return ip
    except Exception as e:
        return None

def check_ip_reputation(ip, api_key):
    """Check IP reputation using AbuseIPDB"""
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Key": api_key,
        "Accept": "application/json"
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }
    
    response = requests.get(url, headers=headers, params=params)
    return response.json()

def analyze_threat(data):
    """Analyze and print threat level"""
    d = data["data"]
    score = d["abuseConfidenceScore"]
    
    print("\n" + "="*50)
    print(f"IP Address     : {d['ipAddress']}")
    print(f"ISP            : {d['isp']}")
    print(f"Country        : {d['countryCode']}")
    print(f"Usage Type     : {d['usageType']}")
    print(f"Is Tor Node    : {d['isTor']}")
    print(f"Total Reports  : {d['totalReports']}")
    print(f"Abuse Score    : {score}/100")
    print("-"*50)
    
    if score == 0 and d['totalReports'] == 0:
        print("VERDICT: ✅ CLEAN - No threats detected")
    elif score < 25:
        print("VERDICT: ⚠️  LOW RISK - Minor reports")
    elif score < 75:
        print("VERDICT: 🔴 MEDIUM RISK - Suspicious activity")
    else:
        print("VERDICT: 🚨 HIGH RISK - Malicious IP!")
    
    if d['isTor']:
        print("⚠️  WARNING: This is a Tor exit node!")
    print("="*50)

# ── Main ──────────────────────────────────────────
API_KEY = "b20d4f9cffb82ce090be3166897db644d8223b65bdecafb654e8689afbf425e6f470599059ce55db"  # paste your key here


target = input("\nEnter domain or IP address: ").strip()

# Check if input is IP or domain
import re
is_ip = re.match(r'^\d+\.\d+\.\d+\.\d+$', target)

if is_ip:
    ip = target
    print(f"\nDirect IP entered: {ip}")
else:
    print(f"\nResolving domain: {target}")
    ip = get_ip(target)
    if not ip:
        print("Could not resolve domain!")
        exit()
    print(f"Domain resolved to IP: {ip}")

print(f"Checking AbuseIPDB...")
result = check_ip_reputation(ip, API_KEY)
analyze_threat(result)