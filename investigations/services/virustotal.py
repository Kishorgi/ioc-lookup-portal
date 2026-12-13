import requests
from decouple import config

BASE = "https://www.virustotal.com/api/v3"
PATHS = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}

def lookup(ioc_type, value):
    url = f"{BASE}/{PATHS[ioc_type]}/{value}"
    headers = {"x-apikey": config("VIRUSTOTAL_KEY")}
    r = requests.get(url, headers=headers, timeout=10)
    if r.status_code == 404:
        return {"not_found": True}
    r.raise_for_status()
    return r.json()