"""Authentication + user management for HashForge.

Deliberately flat: there are no user types/roles — every authenticated user can do everything,
including managing other users. Access to the tool at all requires login (enforced globally by
LoginRequiredMiddleware); the login page is the only public view.

First-run bootstrap: while zero users exist, the login page shows a default username/password as a
hint (settings.BOOTSTRAP_*) and accepts it exactly once to create the first account. After that the
hint is gone. Deleting every user re-enables the bootstrap login — a deliberate, recoverable escape
hatch, not a lockout.
"""
from __future__ import annotations

from django.conf import settings
from django.contrib.auth import authenticate
from django.contrib.auth import login as auth_login
from django.contrib.auth import logout as auth_logout
from django.contrib.auth.decorators import login_not_required
from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST


def _no_users() -> bool:
    return not User.objects.exists()


@never_cache
@login_not_required
def login_view(request):
    if request.user.is_authenticated:
        return redirect("index")

    hint = None
    if _no_users():
        hint = {"username": settings.BOOTSTRAP_USERNAME, "password": settings.BOOTSTRAP_PASSWORD}

    error = ""
    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")

        # Bootstrap: no users yet + the hinted credentials -> create the first account and sign in.
        if _no_users() and username == settings.BOOTSTRAP_USERNAME and password == settings.BOOTSTRAP_PASSWORD:
            user = User.objects.create_user(username=username, password=password)
            auth_login(request, user)
            return redirect("index")

        user = authenticate(request, username=username, password=password)
        if user is not None:
            auth_login(request, user)
            return redirect(request.POST.get("next") or "index")
        error = "Invalid username or password."

    return render(request, "forge/login.html", {"hint": hint, "error": error,
                                                 "next": request.GET.get("next", "")})


@require_POST
def logout_view(request):
    auth_logout(request)
    return redirect("login")


@never_cache
def users_view(request):
    users = User.objects.order_by("username")
    return render(request, "forge/users.html", {
        "users": users,
        "msg": request.GET.get("ok", ""),
        "err": request.GET.get("err", ""),
    })


def _back(ok: str = "", err: str = ""):
    url = reverse("users")
    if ok:
        return redirect(f"{url}?ok={ok}")
    if err:
        return redirect(f"{url}?err={err}")
    return redirect(url)


@require_POST
def create_user(request):
    username = request.POST.get("username", "").strip()
    password = request.POST.get("password", "")
    if not username:
        return _back(err="Username is required.")
    if User.objects.filter(username__iexact=username).exists():
        return _back(err=f"User '{username}' already exists.")
    try:
        validate_password(password)
    except ValidationError as exc:
        return _back(err="; ".join(exc.messages))
    User.objects.create_user(username=username, password=password)
    return _back(ok=f"Created user '{username}'.")


@require_POST
def delete_user(request):
    uid = request.POST.get("user_id", "")
    user = User.objects.filter(pk=uid).first() if uid.isdigit() else None
    if not user:
        return _back(err="No such user.")
    name = user.username
    user.delete()
    return _back(ok=f"Deleted user '{name}'.")


@require_POST
def reset_password(request):
    uid = request.POST.get("user_id", "")
    password = request.POST.get("password", "")
    user = User.objects.filter(pk=uid).first() if uid.isdigit() else None
    if not user:
        return _back(err="No such user.")
    try:
        validate_password(password, user=user)
    except ValidationError as exc:
        return _back(err="; ".join(exc.messages))
    user.set_password(password)
    user.save(update_fields=["password"])
    return _back(ok=f"Reset password for '{user.username}'.")
