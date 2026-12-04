"""Signing flow, locking and co-sign queue.

Run inside the backend container (see README). Keycloak is never called: signing keys are
mocked and id_tokens are signed with a throwaway RSA key.
"""

import contextlib
import time
import uuid
from unittest import mock

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from django.core.cache import cache
from django.test import override_settings
from model_bakery import baker
from vg_care_sso.models import SSOIdentity

from care.emr.models.questionnaire import Questionnaire, QuestionnaireResponse
from care.emr.models.report.report_upload import ReportUpload
from care.emr.models.report.template import Template
from care.utils.tests.base import CareAPITestBase
from vg_care_sign.locks import RecordLocked
from vg_care_sign.models import Addendum, Attestation

ISSUER = "http://sso.test/realms/test"
CLIENT = "care-test"
POLICY = {
    "questionnaire:inst-mlc-registration": {"cosign": True},
    "questionnaire:inst-nocosign": {"cosign": False},
    "report:discharge_summary": {"cosign": True},
}
CONFIG = {
    "vg_care_sso": {"SSO_ISSUER": ISSUER, "SSO_CLIENT_ID": CLIENT},
    "vg_care_sign": {"VG_SIGN_POLICY": POLICY},
}
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
CLINICAL = [
    "can_read_encounter_clinical_data",
    "can_write_encounter_clinical_data",
    "can_submit_encounter_questionnaire",
]
REPORT = ["can_read_encounter", "can_write_encounter"]


@override_settings(PLUGIN_CONFIGS=CONFIG)
class SignTests(CareAPITestBase):
    def setUp(self):
        super().setUp()
        cache.clear()
        self.facility = self.create_facility(user=self.create_super_user())
        self.dept = self.create_facility_organization(
            facility=self.facility, org_type="dept"
        )
        self.patient = self.create_patient()
        self.encounter = self.create_encounter(self.patient, self.facility, self.dept)
        self.author = self.make_user("author", CLINICAL + REPORT)
        self.consultant = self.make_user(
            "consultant", [*CLINICAL, *REPORT, "can_cosign_clinical_record"]
        )
        self.questionnaire = baker.make(Questionnaire, slug="inst-mlc-registration")
        self.qr = self.make_response(self.questionnaire)
        patcher = mock.patch(
            "vg_care_sso.utils.oidc.Verifier._key", return_value=KEY.public_key()
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def make_user(self, name, permissions):
        user = self.create_user(username=name)
        role = self.create_role_with_permissions(permissions)
        self.attach_role_facility_organization_user(self.dept, user, role)
        SSOIdentity.objects.create(user=user, issuer=ISSUER, subject=f"sub-{name}")
        return user

    def make_response(self, questionnaire, created_by=None):
        return baker.make(
            QuestionnaireResponse,
            created_by=created_by or self.author,
            questionnaire=questionnaire,
            patient=self.patient,
            encounter=self.encounter,
            subject_id=self.encounter.external_id,
            responses=[{"question_id": "q1", "values": [{"value": "stab wound"}]}],
            structured_responses={},
        )

    @contextlib.contextmanager
    def storage(self, content):
        """Stored file = `content`; the fingerprint changes whenever the bytes do. S3 copies
        (sealing a signed file) are recorded in `self.s3` and keep the bytes."""
        read = mock.patch(
            "care.emr.utils.file_manager.S3FilesManager.file_contents",
            return_value=("application/pdf", content),
        )
        head = mock.patch(
            "vg_care_sign.views.storage_fingerprint",
            return_value=f"etag-{hash(content)}:{len(content)}",
        )
        s3 = mock.patch("vg_care_sign.content.boto3.client")
        with read as mocked, head, s3 as client:
            self.file_reads = mocked
            self.s3 = client.return_value
            yield

    def shown_sha256(self, user, obj, kind):
        """The content hash the signatures panel returns with the preview (a placeholder
        when the user cannot list the record's signatures)."""
        self.client.force_authenticate(user)
        res = self.client.get(
            "/api/vg_care_sign/attestations/",
            {"resource_type": kind, "resource_id": str(obj.external_id)},
        )
        return res.json()["content_sha256"] if res.status_code == 200 else "0" * 64  # noqa: PLR2004

    def challenge(self, user, resource="qr", role="author", kind=None, expected=None):
        obj = {"qr": self.qr}.get(resource, resource)
        kind = kind or "questionnaire_response"
        if expected is None:
            expected = self.shown_sha256(user, obj, kind)
        self.client.force_authenticate(user)
        return self.client.post(
            "/api/vg_care_sign/challenge/",
            {
                "resource_type": kind,
                "resource_id": str(obj.external_id),
                "role": role,
                "expected_sha256": expected,
            },
            format="json",
        )

    def id_token(self, user, nonce, **over):
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": CLIENT,
            "sub": f"sub-{user.username}",
            "iat": now,
            "exp": now + 300,
            "auth_time": now,
            "nonce": nonce,
            "jti": uuid.uuid4().hex,
            "acr": "signing",
            "amr": ["otp"],
            **over,
        }
        return jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": "k1"})

    def sign(self, user, challenge, **over):
        self.client.force_authenticate(user)
        nonce = over.pop("nonce", challenge["nonce"])
        return self.client.post(
            "/api/vg_care_sign/sign/",
            {
                "challenge_id": challenge["challenge_id"],
                "id_token": self.id_token(user, nonce, **over),
            },
            format="json",
        )

    def author_signs(self):
        ch = self.challenge(self.author).json()
        self.assertEqual(self.sign(self.author, ch).status_code, 201)

    def test_author_signs_and_record_is_valid_and_locked(self):
        res = self.challenge(self.author)
        self.assertEqual(res.status_code, 200)
        ch = res.json()
        signed = self.sign(self.author, ch)
        self.assertEqual(signed.status_code, 201, signed.content)
        row = Attestation.objects.get()
        self.assertEqual(row.role, "author")
        self.assertEqual(row.content_sha256, ch["content_sha256"])
        self.assertEqual(row.idp_sub, "sub-author")
        self.assertEqual(row.amr, ["otp"])
        listed = self.client.get(
            "/api/vg_care_sign/attestations/",
            {
                "resource_type": "questionnaire_response",
                "resource_id": self.qr.external_id,
            },
        ).json()
        self.assertTrue(listed["locked"])
        self.assertTrue(listed["results"][0]["valid"])

    def test_reader_sees_signatures_but_cannot_sign(self):
        self.author_signs()
        reader = self.make_user("reader", ["can_read_encounter_clinical_data"])
        self.client.force_authenticate(reader)
        listed = self.client.get(
            "/api/vg_care_sign/attestations/",
            {
                "resource_type": "questionnaire_response",
                "resource_id": self.qr.external_id,
            },
        )
        self.assertEqual(listed.status_code, 200)
        self.assertFalse(listed.json()["can_sign"])
        self.assertFalse(listed.json()["can_cosign"])
        self.assertEqual(self.challenge(reader).status_code, 403)

    def test_second_author_signature_refused(self):
        self.author_signs()
        ch = self.challenge(self.author).json()
        self.assertEqual(self.sign(self.author, ch).status_code, 409)

    def test_challenge_is_single_use(self):
        ch = self.challenge(self.author).json()
        self.assertEqual(self.sign(self.author, ch).status_code, 201)
        self.assertEqual(self.sign(self.author, ch).status_code, 400)

    def test_expired_challenge(self):
        ch = self.challenge(self.author).json()
        cache.delete(f"vg_care_sign:challenge:{ch['challenge_id']}")
        self.assertEqual(self.sign(self.author, ch).status_code, 400)
        self.assertFalse(Attestation.objects.exists())

    def test_challenge_cannot_be_used_by_another_user(self):
        ch = self.challenge(self.author).json()
        self.assertEqual(self.sign(self.consultant, ch).status_code, 403)

    def test_wrong_nonce_in_token(self):
        ch = self.challenge(self.author).json()
        self.assertEqual(self.sign(self.author, ch, nonce="other").status_code, 403)

    def test_wrong_sub(self):
        ch = self.challenge(self.author).json()
        self.assertEqual(
            self.sign(self.author, ch, sub="someone-else").status_code, 403
        )
        self.assertFalse(Attestation.objects.exists())

    def test_stale_auth_time(self):
        ch = self.challenge(self.author).json()
        stale = int(time.time()) - 600
        self.assertEqual(self.sign(self.author, ch, auth_time=stale).status_code, 403)

    def test_login_before_the_challenge_is_refused(self):
        ch = self.challenge(self.author).json()
        early = int(time.time()) - 60  # fresh enough by age, but before the challenge
        self.assertEqual(self.sign(self.author, ch, auth_time=early).status_code, 403)
        self.assertFalse(Attestation.objects.exists())

    def test_entered_in_error_response_cannot_be_signed(self):
        ch = self.challenge(self.author).json()
        self.qr.status = "entered_in_error"
        self.qr.save()
        self.assertEqual(self.challenge(self.author).status_code, 400)
        self.assertEqual(self.sign(self.author, ch).status_code, 400)
        self.assertFalse(Attestation.objects.exists())

    def test_password_only_login_cannot_sign(self):
        ch = self.challenge(self.author).json()
        self.assertEqual(ch["acr_values"], "signing")
        self.assertEqual(self.sign(self.author, ch, acr="1").status_code, 403)

    @override_settings(
        PLUGIN_CONFIGS={
            **CONFIG,
            "vg_care_sign": {"VG_SIGN_POLICY": POLICY, "VG_SIGN_REQUIRED_ACR": ""},
        }
    )
    def test_required_acr_can_be_switched_off(self):
        ch = self.challenge(self.author).json()
        self.assertEqual(ch["acr_values"], "")
        self.assertEqual(self.sign(self.author, ch, acr="1").status_code, 201)

    def test_missing_auth_time(self):
        ch = self.challenge(self.author).json()
        self.client.force_authenticate(self.author)
        claims = {
            "iss": ISSUER, "aud": CLIENT, "sub": "sub-author", "nonce": ch["nonce"],
            "iat": int(time.time()), "exp": int(time.time()) + 60,
        }  # fmt: skip
        token = jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": "k1"})
        res = self.client.post(
            "/api/vg_care_sign/sign/",
            {"challenge_id": ch["challenge_id"], "id_token": token},
            format="json",
        )
        self.assertEqual(res.status_code, 403)

    def test_hash_changed_between_challenge_and_sign(self):
        ch = self.challenge(self.author).json()
        # queryset.update bypasses the lock, like a direct database edit would.
        QuestionnaireResponse.objects.filter(id=self.qr.id).update(
            responses=[{"question_id": "q1", "values": [{"value": "changed"}]}]
        )
        self.assertEqual(self.sign(self.author, ch).status_code, 409)
        self.assertFalse(Attestation.objects.exists())

    def test_cosign_needs_permission(self):
        self.author_signs()
        self.assertEqual(self.challenge(self.author, role="cosigner").status_code, 403)
        ch = self.challenge(self.consultant, role="cosigner")
        self.assertEqual(ch.status_code, 200)
        self.assertEqual(self.sign(self.consultant, ch.json()).status_code, 201)
        self.assertEqual(Attestation.objects.filter(role="cosigner").count(), 1)

    def test_author_cannot_cosign_own_record(self):
        # The consultant has the permission and wrote the record.
        own = self.make_response(self.questionnaire, created_by=self.consultant)
        ch = self.challenge(self.consultant, own).json()
        self.assertEqual(self.sign(self.consultant, ch).status_code, 201)
        ch = self.challenge(self.consultant, own, role="cosigner").json()
        self.assertEqual(self.sign(self.consultant, ch).status_code, 409)
        listed = self.client.get(
            "/api/vg_care_sign/attestations/",
            {"resource_type": "questionnaire_response", "resource_id": own.external_id},
        ).json()
        self.assertTrue(listed["author_is_me"])
        self.assertFalse(listed["can_cosign"])

    def test_only_the_creator_can_sign_as_author(self):
        # The consultant may write the encounter but did not write this record.
        self.assertEqual(self.challenge(self.consultant).status_code, 403)
        self.assertEqual(self.challenge(self.author).status_code, 200)

    @override_settings(
        PLUGIN_CONFIGS={
            **CONFIG,
            "vg_care_sign": {
                "VG_SIGN_POLICY": {
                    "questionnaire:inst-mlc-registration": {
                        "cosign": True,
                        "author_must_be_creator": False,
                    }
                }
            },
        }
    )
    def test_creator_rule_can_be_switched_off(self):
        self.assertEqual(self.challenge(self.consultant).status_code, 200)

    def test_cosign_before_author_refused(self):
        ch = self.challenge(self.consultant, role="cosigner").json()
        self.assertEqual(self.sign(self.consultant, ch).status_code, 409)

    def test_cosign_refused_when_policy_says_no(self):
        other = self.make_response(baker.make(Questionnaire, slug="inst-nocosign"))
        res = self.challenge(self.consultant, other, role="cosigner")
        self.assertEqual(res.status_code, 400)

    def test_unlisted_record_type_cannot_be_signed(self):
        other = self.make_response(baker.make(Questionnaire, slug="inst-other"))
        self.assertEqual(self.challenge(self.author, other).status_code, 400)

    def test_user_without_encounter_access_cannot_challenge(self):
        stranger = self.create_user(username="stranger")
        self.assertEqual(self.challenge(stranger).status_code, 403)

    def test_locked_response_refuses_edit_and_entered_in_error(self):
        self.author_signs()
        self.client.force_authenticate(self.author)
        url = f"/api/v1/patient/{self.patient.external_id}/questionnaire_response/{self.qr.external_id}/"
        res = self.client.put(url, {"status": "entered_in_error"}, format="json")
        self.assertEqual(res.status_code, 409, res.content)
        self.qr.refresh_from_db()
        self.assertEqual(self.qr.status, "completed")
        with self.assertRaises(RecordLocked):
            self.qr.save()

    def test_unsigned_response_still_editable(self):
        self.qr.status = "entered_in_error"
        self.qr.save()

    def test_tampering_shows_valid_false(self):
        self.author_signs()
        QuestionnaireResponse.objects.filter(id=self.qr.id).update(
            structured_responses={"x": 1}
        )
        listed = self.client.get(
            "/api/vg_care_sign/attestations/",
            {
                "resource_type": "questionnaire_response",
                "resource_id": self.qr.external_id,
            },
        ).json()
        self.assertFalse(listed["results"][0]["valid"])

    def addendum(self, user, text="Correction: wound was left side", **over):
        """Challenge + step-up + post, as the sign pop-up does for an addendum."""
        self.client.force_authenticate(user)
        res = self.client.post(
            "/api/vg_care_sign/addenda/challenge/",
            {
                "resource_type": "questionnaire_response",
                "resource_id": str(self.qr.external_id),
                "text": text,
            },
            format="json",
        )
        if res.status_code != 200:
            return res
        ch = res.json()
        return self.client.post(
            "/api/vg_care_sign/addenda/",
            {
                "challenge_id": ch["challenge_id"],
                "id_token": self.id_token(user, ch["nonce"], **over),
            },
            format="json",
        )

    def test_addendum_is_signed_and_only_on_locked_record(self):
        self.assertEqual(self.addendum(self.author).status_code, 409)
        self.author_signs()
        res = self.addendum(self.author)
        self.assertEqual(res.status_code, 201, res.content)
        self.assertTrue(res.json()["signed"])
        row = Addendum.objects.get()
        self.assertEqual(row.text, "Correction: wound was left side")
        self.assertEqual(row.idp_sub, "sub-author")
        self.assertEqual(row.acr, "signing")
        self.assertEqual(row.parent_sha256, Attestation.objects.get().content_sha256)
        listed = self.client.get(
            "/api/vg_care_sign/addenda/",
            {
                "resource_type": "questionnaire_response",
                "resource_id": self.qr.external_id,
            },
        ).json()
        self.assertEqual(len(listed["results"]), 1)

    def test_addendum_without_step_up_is_refused(self):
        self.author_signs()
        self.client.force_authenticate(self.author)
        plain = self.client.post(
            "/api/vg_care_sign/addenda/",
            {
                "resource_type": "questionnaire_response",
                "resource_id": str(self.qr.external_id),
                "text": "Unsigned correction",
            },
            format="json",
        )
        self.assertEqual(plain.status_code, 400)
        self.assertEqual(self.addendum(self.author, acr="password").status_code, 403)
        self.assertFalse(Addendum.objects.exists())

    def test_addendum_after_discharge(self):
        self.author_signs()
        self.encounter.status = "completed"
        self.encounter.save(update_fields=["status"])
        listed = self.client.get(
            "/api/vg_care_sign/attestations/",
            {
                "resource_type": "questionnaire_response",
                "resource_id": self.qr.external_id,
            },
        ).json()
        self.assertTrue(listed["can_addendum"])
        self.assertEqual(self.addendum(self.author).status_code, 201)

    def test_challenge_only_redeems_for_its_purpose(self):
        self.author_signs()
        self.client.force_authenticate(self.author)
        ch = self.client.post(
            "/api/vg_care_sign/addenda/challenge/",
            {
                "resource_type": "questionnaire_response",
                "resource_id": str(self.qr.external_id),
                "text": "x",
            },
            format="json",
        ).json()
        self.assertEqual(self.sign(self.author, ch).status_code, 400)
        sign_ch = self.challenge(self.consultant, role="cosigner").json()
        self.client.force_authenticate(self.consultant)
        res = self.client.post(
            "/api/vg_care_sign/void/",
            {
                "challenge_id": sign_ch["challenge_id"],
                "id_token": self.id_token(self.consultant, sign_ch["nonce"]),
            },
            format="json",
        )
        self.assertEqual(res.status_code, 400)

    def void(self, user, attestation, reason="Signed the wrong patient's note", **over):
        self.client.force_authenticate(user)
        res = self.client.post(
            "/api/vg_care_sign/void/challenge/",
            {"attestation": str(attestation.external_id), "reason": reason},
            format="json",
        )
        if res.status_code != 200:
            return res
        ch = res.json()
        return self.client.post(
            "/api/vg_care_sign/void/",
            {
                "challenge_id": ch["challenge_id"],
                "id_token": self.id_token(user, ch["nonce"], **over),
            },
            format="json",
        )

    def test_signer_voids_author_signature_which_unlocks_and_voids_cosign(self):
        self.author_signs()
        ch = self.challenge(self.consultant, role="cosigner").json()
        self.assertEqual(self.sign(self.consultant, ch).status_code, 201)
        author_sig = Attestation.objects.get(role="author")
        res = self.void(self.author, author_sig)
        self.assertEqual(res.status_code, 200, res.content)
        self.assertFalse(Attestation.objects.filter(status="signed").exists())
        author_sig.refresh_from_db()
        self.assertEqual(author_sig.voided_by, self.author)
        self.assertEqual(author_sig.void_reason, "Signed the wrong patient's note")
        cosig = Attestation.objects.get(role="cosigner")
        self.assertTrue(cosig.void_reason.startswith("Author signature voided"))
        # Unlocked: the author corrects the note and signs it again.
        self.qr.responses = [{"question_id": "q1", "values": [{"value": "corrected"}]}]
        self.qr.save()
        self.author_signs()
        self.assertEqual(Attestation.objects.filter(status="signed").count(), 1)

    def test_consultant_may_void_others_may_not(self):
        self.author_signs()
        sig = Attestation.objects.get()
        other = self.make_user("other", CLINICAL + REPORT)
        self.assertEqual(self.void(other, sig).status_code, 403)
        self.assertEqual(self.void(self.author, sig, reason="x").status_code, 400)
        self.assertEqual(
            self.void(self.consultant, sig, acr="password").status_code, 403
        )
        self.assertEqual(self.void(self.consultant, sig).status_code, 200)
        self.assertEqual(self.void(self.consultant, sig).status_code, 409)

    def test_death_summary_is_a_signable_report_type(self):
        from care.emr.reports.report_type_registry import ReportTypeRegistry
        from vg_care_sign.settings import DEFAULTS

        self.assertIn("death_summary", ReportTypeRegistry._registry)  # noqa: SLF001
        self.assertEqual(
            DEFAULTS["VG_SIGN_POLICY"]["report:death_summary"], {"cosign": True}
        )

    def test_pending_cosign_queue(self):
        template = baker.make(Template)
        report = baker.make(
            ReportUpload,
            template=template,
            report_type="discharge_summary",
            associating_id=str(self.encounter.external_id),
            upload_completed=True,
            is_archived=False,
            created_by=self.author,
        )
        with self.storage(b"%PDF-1 summary"):
            ch = self.challenge(self.author, report, kind="report_upload").json()
            self.assertEqual(self.sign(self.author, ch).status_code, 201)
            url = "/api/vg_care_sign/pending-cosign/"
            self.client.force_authenticate(self.consultant)
            pending = self.client.get(url, {"facility": self.facility.external_id})
            self.assertEqual(pending.status_code, 200)
            self.assertEqual(pending.json()["count"], 1)
            self.assertEqual(
                pending.json()["results"][0]["resource_id"], str(report.external_id)
            )
            # The author is not offered their own record, and holds no co-sign role.
            self.client.force_authenticate(self.author)
            self.assertEqual(
                self.client.get(
                    url, {"facility": self.facility.external_id}
                ).status_code,
                403,
            )
            ch = self.challenge(
                self.consultant, report, "cosigner", "report_upload"
            ).json()
            self.assertEqual(self.sign(self.consultant, ch).status_code, 201)
            self.client.force_authenticate(self.consultant)
            done = self.client.get(url, {"facility": self.facility.external_id}).json()
            self.assertEqual(done["count"], 0)

    def test_file_change_after_signing_is_invalid(self):
        report = baker.make(
            ReportUpload,
            template=baker.make(Template),
            report_type="discharge_summary",
            associating_id=str(self.encounter.external_id),
            upload_completed=True,
            is_archived=False,
            created_by=self.author,
        )
        with self.storage(b"original"):
            ch = self.challenge(self.author, report, kind="report_upload").json()
            self.assertEqual(self.sign(self.author, ch).status_code, 201)
        with self.storage(b"tampered"):
            self.client.force_authenticate(self.author)
            listed = self.client.get(
                "/api/vg_care_sign/attestations/",
                {"resource_type": "report_upload", "resource_id": report.external_id},
            ).json()
        self.assertFalse(listed["results"][0]["valid"])

    def report(self):
        return baker.make(
            ReportUpload,
            template=baker.make(Template),
            report_type="discharge_summary",
            associating_id=str(self.encounter.external_id),
            upload_completed=True,
            is_archived=False,
            created_by=self.author,
            internal_name="summary.pdf",  # core renames it to <uuid><time>.pdf
        )

    def test_signed_file_is_sealed_under_a_server_only_key(self):
        # Review finding 5: an upload URL for the original key cannot reach the signed bytes.
        report = self.report()
        original = report.internal_name
        with self.storage(b"summary"):
            ch = self.challenge(self.author, report, kind="report_upload").json()
            self.assertEqual(self.sign(self.author, ch).status_code, 201)
        report.refresh_from_db()
        self.assertTrue(report.internal_name.startswith("vgsigned-"))
        self.assertTrue(report.internal_name.endswith(".pdf"))
        copy = self.s3.copy_object.call_args.kwargs
        self.assertTrue(copy["CopySource"]["Key"].endswith(f"/{original}"))
        self.assertTrue(copy["Key"].endswith(f"/{report.internal_name}"))

    def test_bytes_replaced_before_the_seal_are_not_signed(self):
        report = self.report()
        original = report.internal_name
        with self.storage(b"summary"):
            ch = self.challenge(self.author, report, kind="report_upload").json()
            self.file_reads.side_effect = [
                ("application/pdf", b"summary"),  # read before the lock
                ("application/pdf", b"replaced"),  # the sealed copy
            ]
            self.assertEqual(self.sign(self.author, ch).status_code, 409)
        report.refresh_from_db()
        self.assertEqual(report.internal_name, original)
        self.assertFalse(Attestation.objects.exists())

    def test_challenge_refuses_a_version_other_than_the_one_shown(self):
        # Review finding 9: the clinician signs only what the panel showed with the preview.
        report = self.report()
        with self.storage(b"previewed"):
            shown = self.shown_sha256(self.author, report, "report_upload")
        with self.storage(b"replaced"):
            res = self.challenge(
                self.author, report, kind="report_upload", expected=shown
            )
        self.assertEqual(res.status_code, 409, res.content)

    def test_listing_signatures_does_not_redownload_an_unchanged_file(self):
        report = baker.make(
            ReportUpload,
            template=baker.make(Template),
            report_type="discharge_summary",
            associating_id=str(self.encounter.external_id),
            upload_completed=True,
            is_archived=False,
            created_by=self.author,
        )
        params = {"resource_type": "report_upload", "resource_id": report.external_id}
        with self.storage(b"summary"):
            ch = self.challenge(self.author, report, kind="report_upload").json()
            self.assertEqual(self.sign(self.author, ch).status_code, 201)
            reads = self.file_reads.call_count  # challenge + sign
            self.client.force_authenticate(self.author)
            for _ in range(3):
                listed = self.client.get("/api/vg_care_sign/attestations/", params)
                self.assertTrue(listed.json()["results"][0]["valid"])
            self.assertEqual(self.file_reads.call_count, reads)

    def test_pending_cosign_includes_location_departments(self):
        from care.emr.models import FacilityLocation

        other = self.create_facility_organization(
            facility=self.facility, org_type="dept"
        )
        user = self.create_user(username="loc")
        role = self.create_role_with_permissions(
            [*CLINICAL, *REPORT, "can_cosign_clinical_record"]
        )
        self.attach_role_facility_organization_user(other, user, role)
        report = baker.make(
            ReportUpload,
            template=baker.make(Template),
            report_type="discharge_summary",
            associating_id=str(self.encounter.external_id),
            upload_completed=True,
            is_archived=False,
            created_by=self.author,
        )
        with self.storage(b"summary"):
            ch = self.challenge(self.author, report, kind="report_upload").json()
            self.assertEqual(self.sign(self.author, ch).status_code, 201)
        url = "/api/vg_care_sign/pending-cosign/"
        self.client.force_authenticate(user)
        query = {"facility": self.facility.external_id}
        self.assertEqual(self.client.get(url, query).json()["count"], 0)
        location = baker.make(FacilityLocation, facility=self.facility)
        # The model recomputes its cache on save; set it directly.
        FacilityLocation.objects.filter(id=location.id).update(
            facility_organization_cache=[other.id]
        )
        type(self.encounter).objects.filter(id=self.encounter.id).update(
            current_location=location
        )
        self.assertEqual(self.client.get(url, query).json()["count"], 1)
