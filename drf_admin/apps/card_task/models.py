# card_task/models.py
from django.db import models

class Card(models.Model):
    card_id = models.CharField(max_length=50, unique=True)
    card_secret = models.CharField(max_length=100)
    session_key = models.CharField(max_length=256, blank=True, null=True)
    last_appeared_time = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.card_id
