"""Endpoints under /api/vg_care_sign/.

Signing is two calls. `challenge/` binds a single-use nonce to (user, record, content hash,
role). The browser then re-authenticates the user at the IdP with that nonce and posts the
resulting id_token to `sign/`, which trusts only what the IdP signed.
"""

import logging
import secrets
import time
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.db.models import Exists, OuterRef, Q
from django.utils.timezone import now
from pydantic import BaseModel, Field
from pydantic import ValidationError as PydanticValidationError
from rest_framework.exceptions import (
    APIException,
    AuthenticationFailed,
    PermissionDenied,
    ValidationError,
)
from rest_framework.response import Response
from rest_framework.views import APIView
from vg_care_sso.models import SSOIdentity
from vg_care_sso.settings import plugin_settings as sso_settings
from vg_care_sso.utils.oidc import SSOConfigError, Verifier

from care.facility.models.facility import Facility
from care.utils.shortcuts import get_object_or_404
from vg_care_sign.content import (
    check_access,
    check_read,
    check_write,
    content_sha256,
    load_target,
    may,
    signer_display,
    storage_fingerprint,
)
from vg_care_sign.locks import is_locked
from vg_care_sign.models import Addendum, Attestation
from vg_care_sign.permissions import SignAccess
from vg_care_sign.settings import plugin_settings

logger = logging.getLogger(__name__)

CHALLENGE_TTL = 300  # seconds
MAX_PAGE = 100
AUTH_BEFORE_CHALLENGE_LEEWAY = 5  # seconds of clock skew between IdP and CARE
ResourceType = Literal["questionnaire_response", "file_upload", "report_upload"]


class Conflict(APIException):
    status_code = 409
    default_code = "conflict"


class SignUnavailable(APIException):
    status_code = 503
    default_detail = "Signing is not configured."


def parse(model, data):
    try:
        return model(**data)
    except (PydanticValidationError, TypeError) as e:
        raise ValidationError("Invalid request") from e


def _challenge_key(challenge_id) -> str:
    return f"vg_care_sign:challenge:{challenge_id}"


class ChallengeRequest(BaseModel):
    resource_type: ResourceType
    resource_id: UUID
    role: Literal["author", "cosigner"]


class ChallengeView(APIView):
    def post(self, request):
        body = parse(ChallengeRequest, request.data)
        target = load_target(body.resource_type, body.resource_id, signing=True)
        check_access(request.user, target, body.role)
        digest = content_sha256(target, storage_fingerprint(target))
        challenge_id, nonce = uuid4(), secrets.token_urlsafe(32)
        cache.set(
            _challenge_key(challenge_id),
            {
                "user_id": request.user.id,
                "resource_type": body.resource_type,
                "resource_id": str(body.resource_id),
                "role": body.role,
                "content_sha256": digest,
                "nonce": nonce,
                "issued_at": time.time(),
            },
            timeout=CHALLENGE_TTL,
        )
        logger.info(
            "sign challenge user=%s %s=%s role=%s",
            request.user.external_id,
            body.resource_type,
            body.resource_id,
            body.role,
        )
        return Response(
            {
                "challenge_id": str(challenge_id),
                "nonce": nonce,
                "content_sha256": digest,
                "acr_values": plugin_settings.VG_SIGN_REQUIRED_ACR,
                "expires_at": now() + timedelta(seconds=CHALLENGE_TTL),
            }
        )


class SignRequest(BaseModel):
    challenge_id: UUID
    id_token: str = Field(min_length=20, max_length=20000)
    comment: str = Field(default="", max_length=1000)


def _verified_claims(user, id_token: str, nonce: str, issued_at: float) -> dict:
    """The IdP-signed claims, once they prove `user` logged in just now.

    Signature, issuer, audience, expiry and the nonce are checked by vg_care_sso's Verifier.
    Failures are 403, not 401: the CARE session itself is fine and a 401 would log the
    user out in the browser.
    """
    try:
        claims = Verifier().verify_id_token(id_token, nonce)
    except SSOConfigError as e:
        raise SignUnavailable from e
    except AuthenticationFailed as e:
        raise PermissionDenied("Re-authentication could not be verified") from e
    identity = SSOIdentity.objects.filter(user=user).first()
    if (
        not identity
        or claims["sub"] != identity.subject
        or claims["iss"].rstrip("/") != identity.issuer.rstrip("/")
    ):
        raise PermissionDenied("The re-authenticated identity is not this user")
    required_acr = plugin_settings.VG_SIGN_REQUIRED_ACR
    if required_acr and claims.get("acr") != required_acr:
        raise PermissionDenied("Sign with your authenticator code")
    auth_time = claims.get("auth_time")
    if not isinstance(auth_time, int | float) or isinstance(auth_time, bool):
        raise PermissionDenied("The IdP did not report when you authenticated")
    age = time.time() - auth_time
    if age > plugin_settings.VG_SIGN_MAX_AUTH_AGE or age < -sso_settings.SSO_LEEWAY:
        raise PermissionDenied("Re-authentication is too old; sign in again")
    # The login must also be fresh relative to the challenge, not a login from before it.
    if auth_time < issued_at - AUTH_BEFORE_CHALLENGE_LEEWAY:
        raise PermissionDenied("Sign in again after starting to sign")
    return claims


class SignView(APIView):
    def post(self, request):
        body = parse(SignRequest, request.data)
        key = _challenge_key(body.challenge_id)
        challenge = cache.get(key)
        # delete() reports whether this call removed it, so two racing posts cannot both win.
        if not challenge or "issued_at" not in challenge or not cache.delete(key):
            raise ValidationError("The challenge expired or was already used")
        if challenge["user_id"] != request.user.id:
            raise PermissionDenied("This challenge belongs to another user")

        claims = _verified_claims(
            request.user, body.id_token, challenge["nonce"], challenge["issued_at"]
        )
        role = challenge["role"]
        # Read and hash the stored file first, without holding any lock; only the cheap
        # metadata check happens under the row lock below.
        target = load_target(
            challenge["resource_type"], challenge["resource_id"], signing=True
        )
        check_access(request.user, target, role)
        fingerprint = storage_fingerprint(target)
        digest = content_sha256(target, fingerprint)
        if digest != challenge["content_sha256"]:
            raise Conflict("The record changed since the challenge; review it again")
        try:
            with transaction.atomic():
                # Re-load under a row lock: access may have changed, and the record must
                # still be exactly what was hashed (file: same ETag and size).
                target = load_target(
                    challenge["resource_type"],
                    challenge["resource_id"],
                    lock=True,
                    signing=True,
                )
                check_access(request.user, target, role)
                if storage_fingerprint(target) != fingerprint or (
                    fingerprint is None and content_sha256(target) != digest
                ):
                    raise Conflict("The record changed while signing; try again")
                self._check_sequence(request.user, target, role, digest)
                attestation = Attestation.objects.create(
                    facility=target.encounter.facility,
                    resource_type=target.resource_type,
                    resource_external_id=target.obj.external_id,
                    policy_key=target.policy_key,
                    encounter=target.encounter,
                    patient=target.encounter.patient,
                    role=role,
                    signer=request.user,
                    signer_display=signer_display(request.user),
                    signed_at=now(),
                    content_sha256=digest,
                    idp_sub=claims["sub"],
                    auth_time=datetime.fromtimestamp(claims["auth_time"], tz=UTC),
                    acr=str(claims.get("acr", ""))[:255],
                    amr=claims.get("amr") or [],
                    comment=body.comment,
                    created_by=request.user,
                )
        except IntegrityError as e:
            raise Conflict("This record already has that signature") from e
        logger.info(
            "signed attestation=%s user=%s %s=%s role=%s",
            attestation.external_id,
            request.user.external_id,
            target.resource_type,
            target.obj.external_id,
            role,
        )
        return Response(attestation_data(attestation, digest), status=201)

    @staticmethod
    def _check_sequence(user, target, role, digest):
        live = Attestation.objects.filter(
            resource_type=target.resource_type,
            resource_external_id=target.obj.external_id,
            status="signed",
        )
        author = live.filter(role=Attestation.AUTHOR).first()
        if role == Attestation.AUTHOR and author:
            raise Conflict("This version is already signed by its author")
        if role == Attestation.COSIGNER:
            if not author:
                raise Conflict("The author has not signed yet")
            if author.signer_id == user.id:
                raise Conflict("The author cannot co-sign their own record")
            if author.content_sha256 != digest:
                raise Conflict("The record changed after the author signed it")


def attestation_data(a: Attestation, current_sha256: str | None) -> dict:
    return {
        "id": str(a.external_id),
        "role": a.role,
        "signer": str(a.signer.external_id),
        "signer_display": a.signer_display,
        "signed_at": a.signed_at,
        "content_sha256": a.content_sha256,
        "method": a.method,
        "status": a.status,
        "comment": a.comment,
        "valid": a.status == "signed" and a.content_sha256 == current_sha256,
    }


class ResourceQuery(BaseModel):
    resource_type: ResourceType
    resource_id: UUID


def _readable_target(request):
    q = parse(ResourceQuery, request.query_params.dict())
    target = load_target(q.resource_type, q.resource_id)
    check_read(request.user, target)
    return target


class AttestationListView(APIView):
    def get(self, request):
        target = _readable_target(request)
        digest = content_sha256(target, storage_fingerprint(target), cached=True)
        # The unique constraint keeps live rows to two; superseded ones are rare.
        rows = (
            Attestation.objects.filter(
                resource_type=target.resource_type,
                resource_external_id=target.obj.external_id,
            )
            .select_related("signer")
            .order_by("signed_at")[:50]
        )
        author = next(
            (a for a in rows if a.role == Attestation.AUTHOR and a.status == "signed"),
            None,
        )
        author_is_me = bool(author and author.signer_id == request.user.id)
        return Response(
            {
                "locked": is_locked(target.resource_type, target.obj.external_id),
                "cosign_expected": bool(target.policy.get("cosign")),
                # What this user may do now, so the UI shows only usable buttons.
                "can_sign": may(request.user, target, Attestation.AUTHOR),
                "can_cosign": not author_is_me
                and may(request.user, target, Attestation.COSIGNER),
                "author_is_me": author_is_me,
                "can_addendum": _can_write(request.user, target),
                "results": [attestation_data(a, digest) for a in rows],
            }
        )


def _can_write(user, target) -> bool:
    try:
        check_write(user, target)
    except PermissionDenied:
        return False
    return True


class PendingCosignView(APIView):
    """Author-signed records awaiting a co-signature in the user's departments."""

    def get(self, request):
        facility = get_object_or_404(
            Facility, external_id=request.query_params.get("facility")
        )
        orgs = SignAccess().cosign_organization_ids(request.user, facility)
        if orgs is not None and not orgs:
            raise PermissionDenied("You cannot co-sign records in this facility")
        cosign_keys = [
            k for k, v in plugin_settings.VG_SIGN_POLICY.items() if v.get("cosign")
        ]
        cosigned = Attestation.objects.filter(
            resource_type=OuterRef("resource_type"),
            resource_external_id=OuterRef("resource_external_id"),
            role=Attestation.COSIGNER,
            status="signed",
        )
        qs = (
            Attestation.objects.filter(
                facility=facility,
                role=Attestation.AUTHOR,
                status="signed",
                policy_key__in=cosign_keys,
            )
            .exclude(Exists(cosigned))
            .exclude(signer=request.user)
        )
        if orgs is not None:
            # The same two places the co-sign permission itself looks at.
            qs = qs.filter(
                Q(encounter__facility_organization_cache__overlap=orgs)
                | Q(
                    encounter__current_location__facility_organization_cache__overlap=orgs
                )
            )
        try:
            limit = min(max(int(request.query_params.get("limit", 20)), 1), MAX_PAGE)
            offset = max(int(request.query_params.get("offset", 0)), 0)
        except ValueError as e:
            raise ValidationError("limit and offset must be integers") from e
        rows = qs.select_related("signer", "patient", "encounter").order_by(
            "-signed_at"
        )[offset : offset + limit]
        return Response(
            {
                "count": qs.count(),
                "results": [
                    {
                        "attestation": str(a.external_id),
                        "resource_type": a.resource_type,
                        "resource_id": str(a.resource_external_id),
                        "policy_key": a.policy_key,
                        "patient": {
                            "id": str(a.patient.external_id),
                            "name": a.patient.name,
                        },
                        "encounter": str(a.encounter.external_id),
                        "signer_display": a.signer_display,
                        "signed_at": a.signed_at,
                    }
                    for a in rows
                ],
            }
        )


class AddendumRequest(ResourceQuery):
    text: str = Field(min_length=1, max_length=10000)


class AddendumView(APIView):
    """Corrections to a locked record. Append-only."""

    @staticmethod
    def _data(a: Addendum) -> dict:
        return {
            "id": str(a.external_id),
            "author_display": a.author_display,
            "text": a.text,
            "created_date": a.created_date,
        }

    def get(self, request):
        target = _readable_target(request)
        rows = Addendum.objects.filter(
            resource_type=target.resource_type,
            resource_external_id=target.obj.external_id,
        ).order_by("created_date")[:100]
        return Response({"results": [self._data(a) for a in rows]})

    def post(self, request):
        body = parse(AddendumRequest, request.data)
        target = load_target(body.resource_type, body.resource_id)
        check_read(request.user, target)
        check_write(request.user, target)
        if not is_locked(target.resource_type, target.obj.external_id):
            raise Conflict("Only a signed record takes an addendum; edit it instead")
        addendum = Addendum.objects.create(
            facility=target.encounter.facility,
            resource_type=target.resource_type,
            resource_external_id=target.obj.external_id,
            encounter=target.encounter,
            patient=target.encounter.patient,
            author=request.user,
            author_display=signer_display(request.user),
            text=body.text,
            created_by=request.user,
        )
        return Response(self._data(addendum), status=201)
