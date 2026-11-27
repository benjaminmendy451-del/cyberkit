from django.urls import path
from . import views

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("evidence/", views.evidence_list, name="evidence_list"),
    path("evidence/add/", views.evidence_add, name="evidence_add"),
    path("evidence/<int:pk>/", views.evidence_detail, name="evidence_detail"),
    path("evidence/<int:pk>/report/", views.evidence_report, name="evidence_report"),
    path("passwords/", views.password_check, name="password_check"),
]
