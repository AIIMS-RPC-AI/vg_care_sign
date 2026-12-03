"""Refuse every save of a record once its author has signed it.

Core has no per-record hook for response or file updates (the update authorizers see only
the encounter or patient, and superusers skip them), so the lock sits at the model layer:
a pre_save check that answers 409. This also covers soft-delete (BaseModel.delete saves) and
archiving. Corrections go in an Addendum instead. Cost: one indexed EXISTS per save of these
three models.
"""

from django.db import connection
from django.db.models.signals import pre_save
from rest_framework.exceptions import APIException

from care.emr.models import FileUpload
from care.emr.models.questionnaire import QuestionnaireResponse
from care.emr.models.report.report_upload import ReportUpload

LOCKED_MODELS = {
    QuestionnaireResponse: "questionnaire_response",
    FileUpload: "file_upload",
    ReportUpload: "report_upload",
}


class RecordLocked(APIException):
    status_code = 409
    default_code = "record_locked"
    default_detail = "This record is signed and locked. Add an addendum instead."


def is_locked(resource_type, external_id) -> bool:
    from vg_care_sign.models import Attestation

    return Attestation.objects.filter(
        resource_type=resource_type,
        resource_external_id=external_id,
        role=Attestation.AUTHOR,
        status="signed",
    ).exists()


def refuse_locked(sender, instance, **kwargs):
    if instance._state.adding:  # noqa: SLF001
        return
    if connection.in_atomic_block:
        # Wait for a signature being committed on this record (sign holds the same row
        # lock), so the check below sees it. ponytail: outside a transaction there is no
        # lock to wait on and a save can slip in while a signature commits.
        sender._base_manager.select_for_update().filter(pk=instance.pk).first()  # noqa: SLF001
    if is_locked(LOCKED_MODELS[sender], instance.external_id):
        raise RecordLocked


for _model in LOCKED_MODELS:
    pre_save.connect(refuse_locked, sender=_model, dispatch_uid="vg_care_sign_lock")
