"""S3-compatible object storage client for quarantine, validated, and reports buckets (DEC-012)."""

from __future__ import annotations

from typing import Any

import boto3  # type: ignore[import-untyped]
from botocore.client import Config as BotoConfig  # type: ignore[import-untyped]


class StorageClient:
    """Typed wrapper around S3/MinIO presigned URLs and bucket promotion."""

    def __init__(
        self,
        *,
        endpoint_url: str,
        access_key: str,
        secret_key: str,
        public_endpoint_url: str | None = None,
        quarantine_bucket: str = "appready-quarantine",
        validated_bucket: str = "appready-validated",
        reports_bucket: str = "appready-reports",
    ) -> None:
        self._quarantine_bucket = quarantine_bucket
        self._validated_bucket = validated_bucket
        self._reports_bucket = reports_bucket
        self._client: Any = boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            config=BotoConfig(signature_version="s3v4"),
        )
        self._presign_client: Any = (
            self._client
            if not public_endpoint_url or public_endpoint_url == endpoint_url
            else boto3.client(
                "s3",
                endpoint_url=public_endpoint_url,
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key,
                config=BotoConfig(signature_version="s3v4"),
            )
        )

    def create_presigned_upload_url(self, *, object_key: str, expires_in: int = 900) -> str:
        """Issue a short-lived presigned PUT URL bound to the quarantine key."""
        url: str = self._presign_client.generate_presigned_url(
            "put_object",
            Params={"Bucket": self._quarantine_bucket, "Key": object_key},
            ExpiresIn=expires_in,
            HttpMethod="PUT",
        )
        return url

    def promote_to_validated(self, *, object_key: str) -> None:
        """Copy verified object from quarantine to validated and remove quarantine copy."""
        self._client.copy_object(
            Bucket=self._validated_bucket,
            Key=object_key,
            CopySource={"Bucket": self._quarantine_bucket, "Key": object_key},
        )
        self._client.delete_object(Bucket=self._quarantine_bucket, Key=object_key)
