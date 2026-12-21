from django.urls import path

from netprobe import views


urlpatterns = [
    path("meta", views.MetaAPIView.as_view()),
    path("risk-board/meta", views.RiskBoardMetaAPIView.as_view()),
    path("risk-board/overview", views.RiskBoardOverviewAPIView.as_view()),
    path("risk-board/node-distribution", views.RiskBoardNodeDistributionAPIView.as_view()),
    path("risk-board/batch-risk-overview", views.RiskBoardBatchRiskOverviewAPIView.as_view()),
    path("risk-board/globe-layers", views.RiskBoardGlobeLayersAPIView.as_view()),
    path("passive-alerts/overview", views.PassiveAlertsOverviewAPIView.as_view()),
    path("dns-service-quality", views.DnsServiceQualityAPIView.as_view()),
    path("dns-traffic-anomalies", views.DnsTrafficAnomalyAPIView.as_view()),
    path("passive-measurement/fusion", views.PassiveMeasurementFusionAPIView.as_view()),
    path("agents", views.ProbeAgentListAPIView.as_view()),
    path("agents/<int:pk>", views.ProbeAgentDetailAPIView.as_view()),
    path("tasks", views.TaskListCreateAPIView.as_view()),
    path("tasks/<int:pk>", views.TaskDetailAPIView.as_view()),
    path("tasks/<int:pk>/executions", views.TaskExecutionsAPIView.as_view()),
    path("executions/<int:pk>", views.ExecutionDetailAPIView.as_view()),
    path("batch/tasks", views.BatchTaskCreateAPIView.as_view()),
    path("batch/tasks/<int:pk>", views.BatchTaskDetailAPIView.as_view()),
    path("batch/tasks/<int:pk>/rerun", views.BatchTaskRerunAPIView.as_view()),
    path("batch/tasks/<int:pk>/executions", views.BatchTaskExecutionsAPIView.as_view()),
    path("batch/executions/<int:pk>", views.BatchExecutionDetailAPIView.as_view()),
    path("batch/executions/<int:pk>/stop", views.BatchExecutionStopAPIView.as_view()),
    path("batch/executions/<int:pk>/results", views.BatchExecutionResultsAPIView.as_view()),
    path("batch/results/<int:pk>", views.BatchResultDetailAPIView.as_view()),
]
