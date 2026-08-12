from django.urls import path

from . import accounts, views

urlpatterns = [
    path("", views.index, name="index"),
    path("login/", accounts.login_view, name="login"),
    path("logout/", accounts.logout_view, name="logout"),
    path("users/", accounts.users_view, name="users"),
    path("users/create/", accounts.create_user, name="user_create"),
    path("users/delete/", accounts.delete_user, name="user_delete"),
    path("users/reset/", accounts.reset_password, name="user_reset"),
    path("api/identify/", views.api_identify, name="identify"),
    path("api/profile/", views.api_profile, name="profile"),
    path("api/hashcat/", views.api_hashcat, name="hashcat"),
    path("api/wordlists/catalog/", views.api_wordlist_catalog, name="wordlist_catalog"),
    path("api/wordlists/download/", views.api_wordlist_download, name="wordlist_download"),
    path("api/wordlists/progress/", views.api_wordlist_progress, name="wordlist_progress"),
    path("api/wordlists/upload/", views.api_wordlist_upload, name="wordlist_upload"),
    path("api/benchmark/", views.api_benchmark, name="benchmark"),
    path("api/plan/", views.api_plan, name="plan"),
    path("api/crack/", views.api_crack, name="crack"),
    path("api/crack/status/", views.api_crack_status, name="crack_status"),
    path("api/report/", views.api_report, name="report"),
    path("api/report/csv/", views.api_report_csv, name="report_csv"),
]
