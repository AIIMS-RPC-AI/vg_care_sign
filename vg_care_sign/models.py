from django.db import models
from django.db.models import Q

from care.emr.models import EMRBaseModel

RESOURCE_TYPES = ("questionnaire_response", "file_upload", "report_upload")
RESOURCE_TYPE_CHOICES = [(t, t) for t in RESOURCE_TYPES]


class Attestation(EMRBaseModel):
    """One signature on one version of a clinical record.

    `content_sha256` is the hash the signer saw (and re-authenticated against). Whether the
    record still matches is computed on read, never stored, so tampering shows up as
    `valid=false`. Rows are never edited; `status` only moves signed -> superseded.
    """

    AUTHOR = "author"
    COSIGNER = "cosigner"

    facility = models.ForeignKey("facility.Facility", on_delete=models.PROTECT)
    resource_type = models.CharField(max_length=32, choices=RESOURCE_TYPE_CHOICES)
    resource_external_id = models.UUIDField()
    # Policy key the record matched when signed, e.g. "report:discharge_summary".
    policy_key = models.CharField(max_length=300)
    encounter = models.ForeignKey("emr.Encounter", on_delete=models.PROTECT)
    patient = models.ForeignKey("emr.Patient", on_delete=models.PROTECT)
    role = models.CharField(
        max_length=16, choices=[(AUTHOR, AUTHOR), (COSIGNER, COSIGNER)]
    )
    signer = models.ForeignKey("users.User", on_delete=models.PROTECT)
    # Name and role/qualification as they were when signing.
    signer_display = models.CharField(max_length=500)
    signed_at = models.DateTimeField()
    content_sha256 = models.CharField(max_length=64)
    method = models.CharField(max_length=32, default="sso_step_up")
    idp_sub = models.CharField(max_length=255)
    auth_time = models.DateTimeField()
    acr = models.CharField(max_length=255, blank=True, default="")
    amr = models.JSONField(default=list)
    status = models.CharField(
        max_length=16,
        choices=[("signed", "signed"), ("superseded", "superseded")],
        default="signed",
    )
    comment = models.TextField(blank=True, default="")

    class Meta:
        indexes = [
            models.Index(fields=["resource_type", "resource_external_id"]),
            models.Index(fields=["facility", "role", "status", "-signed_at"]),
        ]
        constraints = [
            # At most one live author and one live co-signature per record.
            models.UniqueConstraint(
                fields=["resource_type", "resource_external_id", "role"],
                condition=Q(status="signed"),
                name="vg_care_sign_one_signed_per_role",
            )
        ]


class Addendum(EMRBaseModel):
    """A correction or note added to a locked record. Append-only: no edit endpoint."""

    facility = models.ForeignKey("facility.Facility", on_delete=models.PROTECT)
    resource_type = models.CharField(max_length=32, choices=RESOURCE_TYPE_CHOICES)
    resource_external_id = models.UUIDField()
    encounter = models.ForeignKey("emr.Encounter", on_delete=models.PROTECT)
    patient = models.ForeignKey("emr.Patient", on_delete=models.PROTECT)
    author = models.ForeignKey("users.User", on_delete=models.PROTECT)
    author_display = models.CharField(max_length=500)
    text = models.TextField()

    class Meta:
        indexes = [models.Index(fields=["resource_type", "resource_external_id"])]
