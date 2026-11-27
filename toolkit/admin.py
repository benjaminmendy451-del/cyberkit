from django.contrib import admin
from .models import CustodyEntry, Evidence, PasswordCheck

admin.site.register(Evidence)
admin.site.register(CustodyEntry)
admin.site.register(PasswordCheck)
