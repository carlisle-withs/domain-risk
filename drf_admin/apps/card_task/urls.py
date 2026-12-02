# card_task/urls.py
from django.urls import path
from . import views

urlpatterns = [
    path('login/', views.login, name='login'),
    path('check_task/', views.check_task, name='check_task'),
    path('upload_task/', views.upload_task, name='upload_task'),
]
