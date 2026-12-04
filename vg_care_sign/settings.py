"""Plugin settings.

Resolution order for every key:
    settings.PLUGIN_CONFIGS["vg_care_sign"][key]  ->  environment variable  ->  DEFAULTS[key]
"""

from django.core.signals import setting_changed
from django.dispatch import receiver
from vg_care_sso.settings import PluginSettings

from vg_care_sign.apps import PLUGIN_NAME

DEFAULTS = {
    # Seconds since the user last authenticated at the IdP (`auth_time`) that a step-up
    # id_token may be at most.
    "VG_SIGN_MAX_AUTH_AGE": 120,
    # The `acr` a step-up id_token must carry. The sign pop-up asks the IdP for it
    # (`acr_values`); in Keycloak it maps to a level that asks for the authenticator-app code
    # every time, while the password from sign-in is reused (plans/shared-pc-identity.md).
    # Empty: no level is required, and the pop-up forces a fresh password login instead.
    "VG_SIGN_REQUIRED_ACR": "signing",
    # Which records can be signed. Keys: "questionnaire:<slug>" for a questionnaire
    # response, "report:<file_category or report_type>" for a file. A record whose key is
    # absent cannot be signed. `cosign: true` makes a consultant co-signature expected
    # (listed in pending-cosign); `cosign: false` refuses co-signing for it.
    "VG_SIGN_POLICY": {
        "questionnaire:inst-mlc-registration": {"cosign": False},
        "report:discharge_summary": {"cosign": True},
        "report:death_summary": {"cosign": True},
    },
}

plugin_settings = PluginSettings(PLUGIN_NAME, defaults=DEFAULTS)


@receiver(setting_changed)
def reload_plugin_settings(*args, **kwargs) -> None:
    if kwargs["setting"] == "PLUGIN_CONFIGS":
        plugin_settings.reload()
