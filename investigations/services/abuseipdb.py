import requests
from decouple import config

def check_ip(ip):
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": config("ABUSEIPDB_KEY"), "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    r = requests.get(url, headers=headers, params=params, timeout=10)
    r.raise_for_status()
    return r.json()