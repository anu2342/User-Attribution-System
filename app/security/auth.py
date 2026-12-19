
import os
import secrets

from dotenv import load_dotenv # type: ignore
from fastapi import Header, HTTPException, status

load_dotenv()


API_KEY = os.getenv("UAS_API_KEY")

ALLOWED_HOSTS = {
    host.strip()
    for host in os.getenv("UAS_ALLOWED_HOSTS", "").split(",")
    if host.strip()
}


async def verify_api_key(
    x_api_key: str | None = Header(default=None),
):
    if not API_KEY:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured.",
        )

    if not x_api_key or not secrets.compare_digest(
        x_api_key,
        API_KEY,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
        )

    return True


def verify_host_access(host_id: str):
    if not ALLOWED_HOSTS:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Host authorization is not configured.",
        )

    if host_id not in ALLOWED_HOSTS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access to this host is not authorized.",
        )

    return True
