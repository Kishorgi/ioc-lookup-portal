import requests
from decouple import config

BASE = "https://otx.alienvault.com/api/v1/indicators"
PATHS = {"ip": "IPv4", "domain": "domain", "hash": "file"}

def lookup(ioc_type, value):
    url = f"{BASE}/{PATHS[ioc_type]}/{value}/general"
    headers = {"X-OTX-API-KEY": config("OTX_KEY")}
    r = requests.get(url, headers=headers, timeout=10)
    if r.status_code == 404:
        return {"not_found": True}
    r.raise_for_status()
    return r.json()