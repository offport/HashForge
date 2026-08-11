from django.urls import path

from . import views

app_name = "forge"

urlpatterns = [
    path("", views.index, name="index"),
    path("api/identify/", views.api_identify, name="identify"),
    path("api/profile/", views.api_profile, name="profile"),
]
