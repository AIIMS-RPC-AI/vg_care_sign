#!/usr/bin/env python

"""The setup script."""

from pathlib import Path

from setuptools import find_packages, setup

readme = Path("README.md").read_text()

# vg_care_sso must also be installed and registered: it supplies the JWKS verifier and the
# SSO identity that links a CARE user to a Keycloak subject.
requirements = [
    "django",
    "djangorestframework",
    "pydantic",
]

setup(
    author="Open Healthcare Network",
    author_email="info@ohc.network",
    python_requires=">=3.13",
    classifiers=[
        "Development Status :: 2 - Pre-Alpha",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Natural Language :: English",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.13",
    ],
    description="Electronic signing for CARE clinical records, with SSO step-up re-authentication and co-signing",
    install_requires=requirements,
    license="MIT license",
    long_description=readme,
    long_description_content_type="text/markdown",
    include_package_data=True,
    keywords="vg_care_sign",
    name="vg_care_sign",
    packages=find_packages(include=["vg_care_sign", "vg_care_sign.*"]),
    url="https://github.com/ohcnetwork/vg_care_sign",
    version="0.1.0",
    zip_safe=False,
)
