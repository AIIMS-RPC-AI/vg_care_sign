from django.apps import AppConfig

PLUGIN_NAME = "vg_care_sign"


class VgCareSignConfig(AppConfig):
    name = PLUGIN_NAME
    verbose_name = "VG Care Sign"

    def ready(self):
        # Registering permissions must happen before sync_permissions_roles runs.
        from vg_care_sign import locks, permissions, reports  # noqa: F401
