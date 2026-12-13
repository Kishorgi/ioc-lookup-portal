from django.contrib import admin
from django.urls import path, include
from investigations import views
from accounts import views as accounts_views

urlpatterns = [
    path("admin/", admin.site.urls),
    path("accounts/signup/", accounts_views.signup, name="signup"),
    path("accounts/", include("django.contrib.auth.urls")),
    path("", views.home, name="home"),
    path("search/", views.dashboard, name="dashboard"),
    path("result/<int:inv_id>/", views.result, name="result"),
    path("result/<int:inv_id>/pdf/", views.export_pdf, name="export_pdf"),
    path("history/", views.history, name="history"),
    path("history/export/csv/", views.export_csv, name="export_csv"),
    path("profile/", views.profile, name="profile"),
]