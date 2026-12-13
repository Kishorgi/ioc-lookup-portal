from django.contrib import admin
from django.urls import path, include
from investigations import views

urlpatterns = [
    path("admin/", admin.site.urls),
    path("accounts/", include("django.contrib.auth.urls")),
    path("", views.dashboard, name="dashboard"),
    path("result/<int:inv_id>/", views.result, name="result"),
    path("history/", views.history, name="history"),
]