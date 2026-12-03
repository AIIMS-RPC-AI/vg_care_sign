"""The co-sign permission and the authorization action that checks it."""

import enum

from care.emr.models.organization import FacilityOrganizationUser
from care.security.authorization.base import (
    AuthorizationController,
    AuthorizationHandler,
)
from care.security.permissions.base import PermissionController
from care.security.permissions.constants import Permission, PermissionContext
from care.security.roles.role import ADMIN_ROLE, DOCTOR_ROLE, FACILITY_ADMIN_ROLE


class SignPermissions(enum.Enum):
    can_cosign_clinical_record = Permission(
        "Can co-sign clinical records",
        "Countersign a clinical record already signed by its author",
        PermissionContext.FACILITY,
        [DOCTOR_ROLE, ADMIN_ROLE, FACILITY_ADMIN_ROLE],
    )


class SignAccess(AuthorizationHandler):
    def can_cosign_clinical_record(self, user, encounter):
        """Holds the permission in a department of the encounter (or its location)."""
        orgs = [*encounter.facility_organization_cache]
        if encounter.current_location:
            orgs.extend(encounter.current_location.facility_organization_cache)
        return self.check_permission_in_facility_organization(
            [SignPermissions.can_cosign_clinical_record.name], user, orgs=orgs
        )

    def cosign_organization_ids(self, user, facility):
        """Facility organizations where `user` may co-sign; None means all (superuser)."""
        if user.is_superuser:
            return None
        roles = self.get_role_from_permissions(
            [SignPermissions.can_cosign_clinical_record.name]
        )
        return list(
            FacilityOrganizationUser.objects.filter(
                user=user, organization__facility=facility, role_id__in=roles
            ).values_list("organization_id", flat=True)
        )


PermissionController.register_permission_handler(SignPermissions)
AuthorizationController.register_override_controller(SignAccess)
