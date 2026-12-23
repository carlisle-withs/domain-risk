from django.urls import path

from dnsrisk import views


urlpatterns = [
    path("intel/verdicts", views.IntelVerdictListAPIView.as_view()),
    path("intel/tld-probe", views.IntelTldProbeAPIView.as_view()),
    path("intel/export-jobs", views.IntelExportJobListCreateAPIView.as_view()),
    path("intel/export-jobs/<int:pk>", views.IntelExportJobDetailAPIView.as_view()),
    path("intel/export-jobs/<int:pk>/download", views.IntelExportJobDownloadAPIView.as_view()),
    path("intel/scan-tasks", views.IntelScanTaskListCreateAPIView.as_view()),
    path("intel/scan-tasks/<int:pk>", views.IntelScanTaskDetailAPIView.as_view()),
    path("intel/scan-tasks/<int:pk>/results", views.IntelScanTaskResultsAPIView.as_view()),
    path("domains", views.DomainListCreateAPIView.as_view()),
    path("hosts", views.HostListCreateAPIView.as_view()),
    path("hosts/bulk-approve", views.HostBulkApproveAPIView.as_view()),
    path("ownership-kpis", views.OwnershipKpiAPIView.as_view()),
    path("monitor-profiles", views.MonitorProfileListCreateAPIView.as_view()),
    path("import-manifest", views.ManifestImportAPIView.as_view()),
    path("discover-candidates", views.CandidateDiscoveryAPIView.as_view()),
    path("build-jobs", views.TrustBuildJobListCreateAPIView.as_view()),
    path("build-jobs/<int:pk>", views.TrustBuildJobDetailAPIView.as_view()),
    path("build-jobs/<int:pk>/retry", views.TrustBuildJobRetryAPIView.as_view()),
    path("scan-jobs", views.ScanJobListCreateAPIView.as_view()),
    path("scan-jobs/<int:pk>", views.ScanJobDetailAPIView.as_view()),
    path("scan-jobs/<int:pk>/results", views.ScanJobResultsAPIView.as_view()),
    path("scan-jobs/<int:pk>/report", views.ScanJobReportAPIView.as_view()),
    path("set-analysis", views.SetAnalysisAPIView.as_view()),
    path("hosts/<int:pk>/baseline", views.HostBaselineAPIView.as_view()),
    path("hosts/<int:pk>/candidates", views.HostCandidatesAPIView.as_view()),
    path("hosts/<int:pk>/approve", views.HostApproveAPIView.as_view()),
    path("hosts/<int:pk>/reject", views.HostRejectAPIView.as_view()),
    path("hosts/<int:pk>/snapshots", views.HostSnapshotsAPIView.as_view()),
    path("hosts/<int:pk>/verdicts", views.HostVerdictsAPIView.as_view()),
    path("verdicts/<int:pk>/review", views.VerdictReviewAPIView.as_view()),
    path("feedback", views.RiskFeedbackCreateAPIView.as_view()),
    path("rule-quality", views.RuleQualityAPIView.as_view()),
]
