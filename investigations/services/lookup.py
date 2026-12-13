from . import abuseipdb, virustotal, otx

def lookup_all(ioc_type, value):
    results = {}

    if ioc_type == "ip":
        try:
            results["abuseipdb"] = abuseipdb.check_ip(value)
        except Exception as e:
            results["abuseipdb"] = {"error": str(e)}

    try:
        results["virustotal"] = virustotal.lookup(ioc_type, value)
    except Exception as e:
        results["virustotal"] = {"error": str(e)}

    try:
        results["otx"] = otx.lookup(ioc_type, value)
    except Exception as e:
        results["otx"] = {"error": str(e)}

    return results
