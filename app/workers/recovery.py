"""Lease-aware recovery entry point."""

from app.database.jobs import recover_expired_leases


def recover_interrupted_jobs():
    return recover_expired_leases()
