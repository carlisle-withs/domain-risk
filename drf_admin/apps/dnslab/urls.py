from django.urls import path

from dnslab import views


urlpatterns = [
    path("meta", views.MetaAPIView.as_view()),
    path("status", views.StatusAPIView.as_view()),
    path("start", views.StartAPIView.as_view()),
    path("stop", views.StopAPIView.as_view()),
    path("reset", views.ResetAPIView.as_view()),
    path("query", views.QueryAPIView.as_view()),
    path("trusted/import", views.TrustedImportAPIView.as_view()),
    path("midterm-review/runs", views.MidtermReviewRunListCreateAPIView.as_view()),
    path("midterm-review/runs/<int:pk>", views.MidtermReviewRunDetailAPIView.as_view()),
    path("midterm-review/runs/<int:pk>/cancel", views.MidtermReviewRunCancelAPIView.as_view()),
    path("midterm-review/runs/<int:pk>/steps/<int:step_no>/execute", views.MidtermReviewStepExecuteAPIView.as_view()),
    path("demo-runs", views.DemoRunListCreateAPIView.as_view()),
    path("demo-runs/active/construct", views.DemoRunActiveConstructAPIView.as_view()),
    path("demo-runs/active/detect", views.DemoRunActiveDetectAPIView.as_view()),
    path("demo-runs/<int:pk>", views.DemoRunDetailAPIView.as_view()),
    path("demo-runs/<int:pk>/detection/start", views.DemoRunDetectionStartAPIView.as_view()),
    path("demo-runs/<int:pk>/risks/<str:risk_type>/detection-detail", views.DemoRunRiskDetectionDetailAPIView.as_view()),
    path("demo-runs/<int:pk>/cancel", views.DemoRunCancelAPIView.as_view()),
    path("demo-runs/<int:pk>/report", views.DemoRunReportAPIView.as_view()),
    path("scenarios/<str:code>/<str:action>", views.ScenarioStateAPIView.as_view()),
]

case_urlpatterns = [
    path("dynamic/case_dashboard/", views.CaseDashboardAPIView.as_view()),
    path("dynamic/case_state/", views.CaseStateAPIView.as_view()),
    path("logs/trigger_case_test/", views.TriggerCaseTestAPIView.as_view()),
    path("logs/<int:pk>/case_summary/", views.CaseSummaryAPIView.as_view()),
    path("logs/<int:pk>/results/", views.CaseResultsAPIView.as_view()),
    path("logs/export_results/", views.ExportCaseResultsAPIView.as_view()),
]
