"""Routes for the external REST API, mounted at /api/v1/ (see config/urls.py)."""
from django.urls import path

from . import api_v1

urlpatterns = [
    path("status/", api_v1.status, name="api_v1_status"),
    path("profile/", api_v1.profile, name="api_v1_profile"),
    path("identify/", api_v1.identify_view, name="api_v1_identify"),
    path("benchmark/", api_v1.benchmark, name="api_v1_benchmark"),
    path("plan/", api_v1.plan, name="api_v1_plan"),
    path("wordlists/", api_v1.wordlists, name="api_v1_wordlists"),
    path("crack/", api_v1.crack, name="api_v1_crack"),
    path("crack/<str:job_id>/", api_v1.crack_status, name="api_v1_crack_status"),
    path("report/", api_v1.report_pdf, name="api_v1_report"),
    path("report/csv/", api_v1.report_csv, name="api_v1_report_csv"),
]
