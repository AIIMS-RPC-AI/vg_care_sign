"""Find a signable record, check who may sign it, and hash what they are signing."""

import hashlib
import json
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

import boto3
from botocore.exceptions import ClientError
from django.core.cache import cache
from rest_framework.exceptions import APIException, PermissionDenied, ValidationError

from care.emr.models import Encounter, FileUpload
from care.emr.models.questionnaire import QuestionnaireResponse
from care.emr.models.report.report_upload import ReportUpload
from care.emr.reports.authorizers.utils import read_report_authorizer
from care.security.authorization import AuthorizationController
from care.security.authorization.file_upload import file_authorizer
from care.utils.csp.config import get_client_config
from care.utils.shortcuts import get_object_or_404
from vg_care_sign.models import Attestation
from vg_care_sign.settings import plugin_settings


class StorageUnavailable(APIException):
    status_code = 503
    default_detail = "The stored file could not be read."


@dataclass
class Target:
    resource_type: str
    obj: Any
    encounter: Encounter
    policy_key: str

    @property
    def policy(self) -> dict:
        return plugin_settings.VG_SIGN_POLICY[self.policy_key]


def load_target(
    resource_type: str, resource_id, lock: bool = False, signing: bool = False
) -> Target:
    """Resolve the record and its encounter; 400 when the policy does not allow signing it.

    `lock` takes a row lock on the record (use inside a transaction) so it cannot change
    between hashing and storing the attestation. `signing` (challenge and sign) also refuses a
    questionnaire response that was marked entered in error; reads of its attestations stay open.
    """
    if resource_type == "questionnaire_response":
        qs = QuestionnaireResponse.objects.select_related(
            "questionnaire", "encounter__facility", "encounter__patient"
        )
        obj = get_object_or_404(_lock(qs, lock), external_id=resource_id)
        if not obj.encounter or not obj.questionnaire:
            raise ValidationError(
                "Only encounter questionnaire responses can be signed"
            )
        if signing and obj.status == "entered_in_error":
            raise ValidationError(
                "A questionnaire response entered in error cannot be signed"
            )
        encounter = obj.encounter
        key = f"questionnaire:{obj.questionnaire.slug}"
    elif resource_type == "file_upload":
        obj = get_object_or_404(
            _lock(FileUpload.objects.all(), lock),
            external_id=resource_id,
            upload_completed=True,
            is_archived=False,
        )
        if obj.file_type != "encounter":
            raise ValidationError("Only encounter files can be signed")
        encounter = _encounter(obj.associating_id)
        key = f"report:{obj.file_category}"
    elif resource_type == "report_upload":
        obj = get_object_or_404(
            _lock(ReportUpload.objects.all(), lock),
            external_id=resource_id,
            upload_completed=True,
            is_archived=False,
        )
        encounter = _encounter(obj.associating_id)
        key = f"report:{obj.report_type}"
    else:
        raise ValidationError("Unknown resource_type")
    if key not in plugin_settings.VG_SIGN_POLICY:
        raise ValidationError("This record type is not configured for signing")
    return Target(resource_type, obj, encounter, key)


def _lock(qs, lock):
    return qs.select_for_update(of=("self",)) if lock else qs


def _encounter(external_id) -> Encounter:
    return get_object_or_404(
        Encounter.objects.select_related("facility", "patient", "current_location"),
        external_id=external_id,
    )


def check_read(user, target: Target) -> None:
    """403 unless `user` may read the record (the same checks core's read paths use)."""
    encounter = target.encounter
    call = AuthorizationController.call
    if target.resource_type == "questionnaire_response":
        readable = call("can_view_clinical_data", user, encounter.patient) or call(
            "can_view_encounter_clinical_data", user, encounter
        )
        if not readable:
            raise PermissionDenied("You cannot read this record")
    elif target.resource_type == "file_upload":
        file_authorizer(user, "encounter", encounter.external_id, "read")
    else:
        read_report_authorizer(user, target.obj.report_type, encounter.external_id)


def check_write(user, target: Target) -> None:
    """403 unless `user` may write the record's encounter (see `check_access`)."""
    call = AuthorizationController.call
    if target.resource_type == "questionnaire_response":
        writable = call("can_update_encounter_clinical_data", user, target.encounter)
    else:
        writable = call("can_generate_report_for_encounter", user, target.encounter)
    if not writable:
        raise PermissionDenied("You cannot sign this record")


def check_addendum(user, target: Target) -> None:
    """403 unless `user` may read the record and add a clinical addendum to its encounter,
    also after discharge (a correction must stay possible once the patient has left)."""
    check_read(user, target)
    if not AuthorizationController.call(
        "can_add_clinical_addendum", user, target.encounter
    ):
        raise PermissionDenied("You cannot add an addendum to this record")


def check_void(user, attestation: Attestation, target: Target) -> None:
    """403 unless `user` may void this signature: its signer, or anyone who may co-sign in
    the record's department (the supervising consultant). Owner's decision, 4 Dec 2026."""
    check_read(user, target)
    if attestation.signer_id == user.id:
        return
    if not AuthorizationController.call(
        "can_cosign_clinical_record", user, target.encounter
    ):
        raise PermissionDenied(
            "Only the signer or a consultant can void this signature"
        )


def check_access(user, target: Target, role: str) -> None:
    """Read access to the record, write access to its encounter, and by role:
    author: the record's creator (policy `author_must_be_creator`, default true), so nobody
    can lock a colleague's record; cosigner: the co-sign permission. 403 otherwise (400 if
    the policy forbids a co-signature).

    Files and reports use the report permission for "write" because it, unlike the generic
    encounter write check, is evaluated for completed encounters too (discharge summaries
    are signed around discharge).
    """
    check_read(user, target)
    check_write(user, target)
    if role == Attestation.AUTHOR:
        if (
            target.policy.get("author_must_be_creator", True)
            and target.obj.created_by_id != user.id
        ):
            raise PermissionDenied("Only the author of this record can sign it")
        return
    if not target.policy.get("cosign"):
        raise ValidationError("This record type does not take a co-signature")
    if not AuthorizationController.call(
        "can_cosign_clinical_record", user, target.encounter
    ):
        raise PermissionDenied("You cannot co-sign records in this department")


def may(user, target: Target, role: str) -> bool:
    try:
        check_access(user, target, role)
    except (PermissionDenied, ValidationError):
        return False
    return True


def storage_fingerprint(target: Target) -> str | None:
    """ETag and size of the stored file (a cheap HEAD request); None for responses."""
    if target.resource_type == "questionnaire_response":
        return None
    obj = target.obj
    config, bucket = get_client_config(obj.files_manager.bucket_type)
    try:
        head = boto3.client("s3", **config).head_object(
            Bucket=bucket, Key=f"{obj.file_type}/{obj.internal_name}"
        )
    except ClientError as e:
        raise StorageUnavailable from e
    return f"{head['ETag']}:{head['ContentLength']}"


SIGNED_PREFIX = "vgsigned-"


def seal_file(target: Target) -> str:
    """Copy a file about to get its author signature to a fresh server-only key, point the
    record at it and return the copy's SHA-256 (review finding 5).

    Core issues the one upload URL for the original key, and it stays valid for an hour, so
    whoever holds it can still replace those bytes. No upload URL ever names the new key, so
    what was signed is what every later read serves. Call under the record's row lock. Files
    already sealed (a co-signature) are hashed as they are. ponytail: if the transaction rolls
    back, the copy is left as an orphan object in the bucket.
    """
    obj = target.obj
    if not obj.internal_name.startswith(SIGNED_PREFIX):
        config, bucket = get_client_config(obj.files_manager.bucket_type)
        new_name = f"{SIGNED_PREFIX}{uuid4().hex}{obj.get_extension()}"
        try:
            boto3.client("s3", **config).copy_object(
                Bucket=bucket,
                CopySource={
                    "Bucket": bucket,
                    "Key": f"{obj.file_type}/{obj.internal_name}",
                },
                Key=f"{obj.file_type}/{new_name}",
            )
        except ClientError as e:
            raise StorageUnavailable from e
        # QuerySet.update: the record is not locked yet, and no other field may change.
        type(obj).objects.filter(pk=obj.pk).update(internal_name=new_name)
        obj.internal_name = new_name
    return content_sha256(target)


def content_sha256(target: Target, fingerprint: str | None = None, cached=False) -> str:
    """Responses: canonical JSON (sorted keys, no whitespace) of the answers. Files: the
    stored bytes, via the file manager (a signed file is small: a rendered PDF).

    `cached` (listing signatures) reuses a file's hash while its `fingerprint` is
    unchanged instead of downloading it again; challenge and sign always read the file.
    """
    obj = target.obj
    if target.resource_type == "questionnaire_response":
        payload = json.dumps(
            {
                "responses": obj.responses,
                "structured_responses": obj.structured_responses,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
        return hashlib.sha256(payload).hexdigest()
    key = f"vg_care_sign:hash:{target.resource_type}:{obj.external_id}:{fingerprint}"
    if cached and fingerprint and (hit := cache.get(key)):
        return hit
    try:
        _, payload = obj.files_manager.file_contents(obj)
    except ClientError as e:
        raise StorageUnavailable from e
    digest = hashlib.sha256(payload).hexdigest()
    if fingerprint:
        cache.set(key, digest, timeout=24 * 3600)
    return digest


def signer_display(user) -> str:
    degrees = [
        q["degree"]
        for q in (user.qualifications or [])
        if isinstance(q, dict) and q.get("degree")
    ]
    role = ", ".join(filter(None, [user.user_type, *degrees]))
    return f"{user.full_name} ({role})" if role else user.full_name
