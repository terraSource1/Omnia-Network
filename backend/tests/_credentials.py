# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""Credentials of the administrator seeded into the throwaway test database, regenerated on every run."""
import secrets

TEST_ADMIN_USERNAME = "Test Administrator"
# the suffix makes every run pass the password rule of session 19k (3 of 4 character classes)
TEST_ADMIN_PASSWORD = secrets.token_urlsafe(16) + "-Aa1"
