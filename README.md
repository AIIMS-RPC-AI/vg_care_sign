# vg_care_sign

CARE backend plug for **electronic signing with SSO step-up re-authentication**. A doctor
signs a record (a discharge summary, an MLC registration) by logging in again at the IdP at
that moment; a consultant can co-sign. A signed record is locked. Corrections become addenda.

Needs `vg_care_sso` installed and registered: it supplies the JWKS/ID-token verifier and the
`SSOIdentity` that links a CARE user to an IdP subject. Users who never signed in through
SSO cannot sign.

## Flow

1. `POST challenge/` `{resource_type, resource_id, role}` checks access, hashes the record and
   returns `{challenge_id, nonce, content_sha256, acr_values, expires_at}`. The nonce lives 5 minutes in
   the cache, is single-use and is bound to user + record + hash + role.
2. The browser opens the IdP authorize URL with `acr_values=<acr_values>` and `nonce=<nonce>`,
   exchanges the code (PKCE, public client) and posts the `id_token`. Keycloak maps `signing`
   to a level that asks for the authenticator-app code every time and reuses the sign-in
   password (`ohc_plans/dev/seed_vg_sso_care.sh`, flow `care-stepup`). With
   `VG_SIGN_REQUIRED_ACR` empty, the pop-up forces a fresh login (`prompt=login`, `max_age=0`).
3. `POST sign/` `{challenge_id, id_token, comment?}` verifies the token (signature, issuer,
   audience, nonce via `vg_care_sso`), requires `acr` = `VG_SIGN_REQUIRED_ACR` and `auth_time` within `VG_SIGN_MAX_AUTH_AGE`
   seconds and `sub` = the user's linked SSO identity, re-hashes the record under a row lock
   (409 if it changed), and stores an `Attestation`.

`resource_type`: `questionnaire_response`, `file_upload` (an uploaded `FileUpload`) or
`report_upload` (a generated `ReportUpload`; this is what core's report generator creates
for a discharge summary).

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `challenge/` | start a signature (above) |
| POST | `sign/` | finish it; 201 with the attestation |
| GET | `attestations/?resource_type=&resource_id=` | signatures, `locked`, `cosign_expected`, `can_sign`, `can_cosign`, `can_addendum`, `author_is_me` (for the caller) and per signature `valid` (hash still matches). Readable by anyone who can read the record |
| GET | `pending-cosign/?facility=&limit=&offset=` | author-signed records with no co-signature in the user's departments (the encounter's `facility_organization_cache`); `{count, results}` |
| POST | `addenda/challenge/` `{resource_type, resource_id, text}` | start a signed addendum to a locked record; the text and the record's hash are bound to the challenge. Allowed with clinical write permission in the encounter's department, also after discharge |
| GET / POST | `addenda/` | list addenda (`signed` is false for ones from before signing was required) / finish one with `{challenge_id, id_token}`; a plain `{text}` post is refused |
| POST | `void/challenge/` `{attestation, reason}` | start voiding a signature made in error: its signer, or anyone who may co-sign in the department; reason required |
| POST | `void/` `{challenge_id, id_token}` | finish it: the signature becomes `superseded` with `voided_by`, `voided_at`, `void_reason`. Voiding the author's signature also voids the co-signature and unlocks the record |

Every challenge carries a `purpose` (`sign`, `addendum`, `void`) and is redeemed only by its own
endpoint, once, by the user it was issued to, with a fresh step-up login (`acr`).

Access: the user must read the record and write the encounter; for `cosigner` also hold
`can_cosign_clinical_record` (roles Doctor, Admin, Facility Admin) in a department of the
encounter. The author cannot co-sign. As author the user must also be the record's creator (`created_by`), unless the policy entry sets `author_must_be_creator: false`. Files and reports use the encounter report permission
for "write" because it also works on completed encounters. Questionnaire responses use
`can_update_encounter_clinical_data`, which refuses closed encounters.

The plug also registers the `death_summary` report type (an encounter report, like core's
discharge summary). A facility needs a death summary template before one can be generated.

## Locking

A `pre_save` check on `QuestionnaireResponse`, `FileUpload` and `ReportUpload` raises 409 for
any save of a record with a live author attestation (edits, entered-in-error, archive,
soft-delete), superusers included. Inside a transaction the check first takes the record's row lock, so a save cannot slip past a signature that is committing; outside one a very small window remains. No change to core. Bulk `QuerySet.update()` and raw SQL
bypass it, as for any model signal.

## Settings

`PLUGIN_CONFIGS["vg_care_sign"]`, then environment, then default.

| Setting | Default | Purpose |
| --- | --- | --- |
| `VG_SIGN_MAX_AUTH_AGE` | `120` | max seconds since the IdP login (`auth_time`) |
| `VG_SIGN_REQUIRED_ACR` | `"signing"` | `acr` the step-up id_token must carry; `""` requires none |
| `VG_SIGN_POLICY` | MLC `cosign: false`, `report:discharge_summary` and `report:death_summary` `cosign: true` | which records can be signed, and whether co-signing is expected |

For files, `attestations` reuses the stored hash while the object's ETag and size are unchanged (a HEAD request); challenge and sign always read and hash the whole file, and sign does so before taking the row lock.

Policy keys: `questionnaire:<questionnaire slug>` or `report:<file_category | report_type>`.
A record whose key is not listed cannot be signed.

After installing, run `python manage.py migrate` and `sync_permissions_roles` (registers
`can_cosign_clinical_record`). Challenge and sign calls are logged; the models go through
CARE's audit log when `AUDIT_LOG_ENABLED` is on.

## Tests

    docker exec -w /app -e PYTHONPATH=/plugins/vg_care_sign -e ADDITIONAL_PLUGS='[...]' \
      care-backend-1 python manage.py test vg_care_sign.tests --keepdb

JWKS verification is mocked; Keycloak is never called.
