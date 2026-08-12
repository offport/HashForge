from django.urls import path

from . import views

app_name = "forge"

urlpatterns = [
    path("", views.index, name="index"),
    path("api/identify/", views.api_identify, name="identify"),
    path("api/profile/", views.api_profile, name="profile"),
    path("api/hashcat/", views.api_hashcat, name="hashcat"),
    path("api/wordlists/catalog/", views.api_wordlist_catalog, name="wordlist_catalog"),
    path("api/wordlists/download/", views.api_wordlist_download, name="wordlist_download"),
    path("api/wordlists/progress/", views.api_wordlist_progress, name="wordlist_progress"),
]
