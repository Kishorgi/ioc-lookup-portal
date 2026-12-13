import re
import csv
import textwrap
import ipaddress
from django.http import HttpResponse
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect, get_object_or_404
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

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


@login_required
def export_csv(request):
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="investigations.csv"'
    writer = csv.writer(response)
    writer.writerow(["Date", "IOC", "Type", "Verdict", "Score", "Reasons"])
    investigations = (
        Investigation.objects.filter(user=request.user)
        .select_related("ioc")
        .order_by("-created_at")
    )
    for inv in investigations:
        writer.writerow([
            inv.created_at.strftime("%Y-%m-%d %H:%M"),
            inv.ioc.value,
            inv.ioc.get_ioc_type_display(),
            inv.get_verdict_display(),
            inv.risk_score,
            inv.reasoning.replace("\n", " | "),
        ])
    return response


@login_required
def export_pdf(request, inv_id):
    inv = get_object_or_404(Investigation, id=inv_id, user=request.user)
    response = HttpResponse(content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="report_{inv.id}.pdf"'

    p = canvas.Canvas(response, pagesize=A4)
    _, height = A4
    y = height - 60

    p.setFont("Helvetica-Bold", 18)
    p.drawString(50, y, "IOC Investigation Report")
    y -= 40

    p.setFont("Helvetica", 11)
    lines = [
        f"IOC: {inv.ioc.value}",
        f"Type: {inv.ioc.get_ioc_type_display()}",
        f"Verdict: {inv.get_verdict_display()}",
        f"Risk score: {inv.risk_score} / 100",
        f"Date: {inv.created_at.strftime('%Y-%m-%d %H:%M')}",
        f"Analyst: {inv.user.username}",
        "",
        "Why this verdict:",
    ]
    for reason in inv.reasoning.split("\n"):
        lines.extend(textwrap.wrap("- " + reason, 90))
    lines.append("")
    lines.append("Sources checked: " + ", ".join(s.provider for s in inv.sources.all()))

    for line in lines:
        if y < 60:
            p.showPage()
            p.setFont("Helvetica", 11)
            y = height - 60
        p.drawString(50, y, line)
        y -= 18

    p.save()
    return response


@login_required
def profile(request):
    saved = False
    if request.method == "POST":
        u = request.user
        u.first_name = request.POST.get("first_name", "").strip()
        u.last_name = request.POST.get("last_name", "").strip()
        u.email = request.POST.get("email", "").strip()
        u.save()
        saved = True

    qs = Investigation.objects.filter(user=request.user)
    stats = {
        "total": qs.count(),
        "malicious": qs.filter(verdict="malicious").count(),
        "suspicious": qs.filter(verdict="suspicious").count(),
        "benign": qs.filter(verdict="benign").count(),
    }
    return render(request, "profile.html", {"stats": stats, "saved": saved})



def home(request):
    return render(request, "home.html")