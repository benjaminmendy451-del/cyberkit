from django.conf import settings
from django.db import models
from django.utils import timezone

from .forensics import chain_hash


class Evidence(models.Model):
    case_id = models.CharField(max_length=40, db_index=True)
    filename = models.CharField(max_length=255)
    size = models.BigIntegerField()
    md5 = models.CharField(max_length=32)
    sha1 = models.CharField(max_length=40)
    sha256 = models.CharField(max_length=64)
    file_type = models.CharField(max_length=60)
    extension_mismatch = models.BooleanField(default=False)
    entropy = models.FloatField()
    high_entropy = models.BooleanField(default=False)
    examiner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    notes = models.TextField(blank=True)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created"]
        verbose_name_plural = "evidence"

    def __str__(self):
        return f"{self.case_id}: {self.filename}"

    @property
    def flags(self):
        out = []
        if self.extension_mismatch:
            out.append("Extension does not match real file type")
        if self.high_entropy:
            out.append("High entropy (possibly encrypted or compressed)")
        return out

    def log(self, action, actor, note=""):
        """Append a hash-chained custody entry."""
        last = self.custody.order_by("-id").first()
        prev = last.entry_hash if last else "GENESIS"
        now = timezone.now()
        payload = f"{self.pk}|{action}|{actor.get_username()}|{note}|{now.isoformat()}"
        return CustodyEntry.objects.create(
            evidence=self, action=action, actor=actor, note=note,
            timestamp=now, prev_hash=prev, entry_hash=chain_hash(prev, payload),
        )

    def verify_chain(self):
        """Re-compute every link; False means the log was edited."""
        prev = "GENESIS"
        for e in self.custody.order_by("id"):
            payload = f"{self.pk}|{e.action}|{e.actor.get_username()}|{e.note}|{e.timestamp.isoformat()}"
            if e.prev_hash != prev or e.entry_hash != chain_hash(prev, payload):
                return False
            prev = e.entry_hash
        return True


class CustodyEntry(models.Model):
    evidence = models.ForeignKey(Evidence, on_delete=models.CASCADE, related_name="custody")
    action = models.CharField(max_length=60)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    note = models.CharField(max_length=255, blank=True)
    timestamp = models.DateTimeField()
    prev_hash = models.CharField(max_length=64)
    entry_hash = models.CharField(max_length=64)

    class Meta:
        ordering = ["id"]
        verbose_name_plural = "custody entries"


class PasswordCheck(models.Model):
    """Only the RESULT is stored. The password itself is never saved."""
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    length = models.PositiveSmallIntegerField()
    score = models.PositiveSmallIntegerField()
    label = models.CharField(max_length=20)
    breach_count = models.IntegerField(null=True, blank=True)  # None = lookup failed
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created"]
