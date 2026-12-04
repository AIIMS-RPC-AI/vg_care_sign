"""URL routes.

Core mounts this module at /api/vg_care_sign/ via the PLUGIN_APPS loop in
config/urls.py. Do not repeat that prefix here.
"""

from django.urls import path

from vg_care_sign import views

urlpatterns = [
    path("challenge/", views.ChallengeView.as_view(), name="vg_care_sign-challenge"),
    path("sign/", views.SignView.as_view(), name="vg_care_sign-sign"),
    path(
        "attestations/",
        views.AttestationListView.as_view(),
        name="vg_care_sign-attestations",
    ),
    path(
        "pending-cosign/",
        views.PendingCosignView.as_view(),
        name="vg_care_sign-pending-cosign",
    ),
    path("addenda/", views.AddendumView.as_view(), name="vg_care_sign-addenda"),
    path(
        "addenda/challenge/",
        views.AddendumChallengeView.as_view(),
        name="vg_care_sign-addendum-challenge",
    ),
    path(
        "void/challenge/",
        views.VoidChallengeView.as_view(),
        name="vg_care_sign-void-challenge",
    ),
    path("void/", views.VoidView.as_view(), name="vg_care_sign-void"),
]
