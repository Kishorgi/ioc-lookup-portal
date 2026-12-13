from django.db import models
from django.contrib.auth.models import User

class IOC(models.Model):
    TYPES = [('ip', 'IP Address'), ('domain', 'Domain'), ('hash', 'File Hash')]
    value = models.CharField(max_length=255, unique=True)
    ioc_type = models.CharField(max_length=10, choices=TYPES)
    first_seen = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.ioc_type}: {self.value}"

class Investigation(models.Model):
    VERDICTS = [('benign', 'Benign'), ('suspicious', 'Suspicious'),
                ('malicious', 'Malicious'), ('unknown', 'Unknown')]
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    ioc = models.ForeignKey(IOC, on_delete=models.CASCADE)
    verdict = models.CharField(max_length=12, choices=VERDICTS, default='unknown')
    risk_score = models.IntegerField(default=0)
    reasoning = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

class SourceResult(models.Model):
    investigation = models.ForeignKey(Investigation, on_delete=models.CASCADE,
                                      related_name='sources')
    provider = models.CharField(max_length=30)
    raw_json = models.JSONField()
    fetched_at = models.DateTimeField(auto_now_add=True)