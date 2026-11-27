from django.contrib import messages
from django.contrib.auth.decorators import login_required
from datetime import timedelta

from django.db.models import Count
from django.db.models.functions import TruncDate
from django.utils import timezone
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render

from . import forensics, passwords
from .forms import EvidenceUploadForm, PasswordForm, VerifyForm
from .models import Evidence, PasswordCheck


def _pct(n, top):
    return round(100 * n / top) if top else 0


@login_required
def dashboard(request):
    ev = Evidence.objects.all()
    checks = PasswordCheck.objects.filter(user=request.user)

    # Evidence added per day, last 7 days
    today = timezone.localdate()
    days = [today - timedelta(days=i) for i in range(6, -1, -1)]
    per_day = {r["d"]: r["n"] for r in ev.filter(created__date__gte=days[0])
               .annotate(d=TruncDate("created")).values("d").annotate(n=Count("id"))}
    day_counts = [per_day.get(d, 0) for d in days]
    top = max(day_counts + [1])
    evidence_chart = [{"label": d.strftime("%a"), "n": n, "pct": _pct(n, top)}
                      for d, n in zip(days, day_counts)]

    # Password strength distribution
    names = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]
    dist = {r["score"]: r["n"] for r in checks.values("score").annotate(n=Count("id"))}
    top2 = max(list(dist.values()) + [1])
    strength_chart = [{"label": names[i], "n": dist.get(i, 0), "pct": _pct(dist.get(i, 0), top2), "score": i}
                      for i in range(5)]

    return render(request, "toolkit/dashboard.html", {
        "evidence_count": ev.count(),
        "flagged_count": ev.filter(extension_mismatch=True).count() + ev.filter(high_entropy=True, extension_mismatch=False).count(),
        "cases": ev.values("case_id").annotate(n=Count("id")).order_by("-n")[:5],
        "recent": ev[:5],
        "check_count": checks.count(),
        "weak_count": checks.filter(score__lte=1).count(),
        "breached_count": checks.filter(breach_count__gt=0).count(),
        "recent_checks": checks[:5],
        "evidence_chart": evidence_chart,
        "strength_chart": strength_chart,
    })


@login_required
def evidence_list(request):
    return render(request, "toolkit/evidence_list.html", {"items": Evidence.objects.select_related("examiner")})


@login_required
def evidence_add(request):
    form = EvidenceUploadForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        f = form.cleaned_data["file"]
        facts = forensics.analyse_stream(f.chunks(), f.name)  # file is never saved
        item = Evidence.objects.create(
            case_id=form.cleaned_data["case_id"].strip().upper(), filename=f.name[:255],
            examiner=request.user, notes=form.cleaned_data["notes"], **facts)
        item.log("Acquired and hashed", request.user, f"SHA-256 {facts['sha256'][:16]}...")
        return redirect("evidence_detail", pk=item.pk)
    return render(request, "toolkit/evidence_add.html", {"form": form})


@login_required
def evidence_detail(request, pk):
    item = get_object_or_404(Evidence, pk=pk)
    verify_form = VerifyForm()
    if request.method == "POST":
        verify_form = VerifyForm(request.POST, request.FILES)
        if verify_form.is_valid():
            f = verify_form.cleaned_data["file"]
            new = forensics.analyse_stream(f.chunks(), f.name)
            if new["sha256"] == item.sha256:
                item.log("Integrity verified: MATCH", request.user)
                messages.success(request, "SHA-256 matches. The file is unchanged.")
            else:
                item.log("Integrity verified: MISMATCH", request.user, f"got {new['sha256'][:16]}...")
                messages.error(request, "SHA-256 does NOT match. The file has changed.")
            return redirect("evidence_detail", pk=pk)
    return render(request, "toolkit/evidence_detail.html", {
        "item": item, "verify_form": verify_form, "chain_ok": item.verify_chain()})


@login_required
def evidence_report(request, pk):
    item = get_object_or_404(Evidence, pk=pk)
    item.log("Report generated", request.user)
    lines = [
        "DIGITAL FORENSICS EVIDENCE REPORT", "=" * 40,
        f"Case ID    : {item.case_id}", f"File name  : {item.filename}",
        f"Size       : {item.size} bytes", f"Real type  : {item.file_type}",
        f"MD5        : {item.md5}", f"SHA-1      : {item.sha1}", f"SHA-256    : {item.sha256}",
        f"Entropy    : {item.entropy} / 8", f"Examiner   : {item.examiner.get_username()}",
        f"Acquired   : {item.created:%Y-%m-%d %H:%M %Z}",
        "Flags      : " + ("; ".join(item.flags) or "none"), "",
        "CHAIN OF CUSTODY", "-" * 40,
    ]
    for e in item.custody.select_related("actor"):
        lines.append(f"{e.timestamp:%Y-%m-%d %H:%M:%S} | {e.actor.get_username()} | {e.action} | {e.note}")
    lines += ["", f"Custody log integrity: {'INTACT' if item.verify_chain() else 'TAMPERED'}"]
    resp = HttpResponse("\n".join(lines), content_type="text/plain; charset=utf-8")
    resp["Content-Disposition"] = f'attachment; filename="{item.case_id}-{item.pk}-report.txt"'
    return resp


@login_required
def password_check(request):
    form = PasswordForm(request.POST or None)
    result = None
    if request.method == "POST" and form.is_valid():
        pw = form.cleaned_data["password"]
        result = passwords.strength(pw)
        result["breaches"] = passwords.breach_count(pw)
        PasswordCheck.objects.create(
            user=request.user, length=len(pw), score=result["score"],
            label=result["label"], breach_count=result["breaches"])
        del pw  # never stored
    return render(request, "toolkit/password_check.html", {"form": PasswordForm(), "result": result})
