import re
import ipaddress
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect, get_object_or_404

from .models import IOC, Investigation, SourceResult
from .scoring import score_ioc
from .services.lookup import lookup_all


def detect_type(value):
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", value):
        return "hash"
    if re.fullmatch(r"([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}", value):
        return "domain"
    return None


@login_required
def dashboard(request):
    error = None
    if request.method == "POST":
        value = request.POST.get("ioc", "").strip().lower()
        ioc_type = detect_type(value)
        if not ioc_type:
            error = "Please enter a valid IP address, domain or file hash."
        else:
            results = lookup_all(ioc_type, value)
            analysis = score_ioc(results)
            ioc, _ = IOC.objects.get_or_create(
                value=value, defaults={"ioc_type": ioc_type}
            )
            inv = Investigation.objects.create(
                user=request.user,
                ioc=ioc,
                verdict=analysis["verdict"],
                risk_score=analysis["score"],
                reasoning="\n".join(analysis["reasons"]),
            )
            for provider, data in results.items():
                SourceResult.objects.create(
                    investigation=inv, provider=provider, raw_json=data
                )
            return redirect("result", inv_id=inv.id)
    return render(request, "dashboard.html", {"error": error})


@login_required
def result(request, inv_id):
    inv = get_object_or_404(Investigation, id=inv_id, user=request.user)
    return render(
        request,
        "result.html",
        {"inv": inv, "reasons": inv.reasoning.split("\n")},
    )
    


@login_required
def history(request):
    investigations = (
        Investigation.objects.filter(user=request.user)
        .select_related("ioc")
        .order_by("-created_at")
    )
    return render(request, "history.html", {"investigations": investigations})