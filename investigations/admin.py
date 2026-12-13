from django.contrib import admin
from .models import IOC, Investigation, SourceResult

admin.site.register([IOC, Investigation, SourceResult])