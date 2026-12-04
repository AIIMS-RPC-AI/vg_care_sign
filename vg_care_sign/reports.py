"""The death summary: an encounter report generated from a template, like core's discharge
summary, and signed with a consultant's co-signature (`report:death_summary` in
VG_SIGN_POLICY). Owner's decision, 4 Dec 2026. A facility still needs a death summary template.
"""

from care.emr.models.encounter import Encounter
from care.emr.reports.authorizers.encounter import EncounterReportAuthorizer
from care.emr.reports.report_type_registry import ReportTypeRegistry

ReportTypeRegistry.register(
    key="death_summary",
    display_name="Death Summary",
    associating_model=Encounter,
    authorizer_class=EncounterReportAuthorizer,
    description="Death summary generated for an encounter",
)
