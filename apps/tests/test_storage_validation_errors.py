"""Provider checks must tell a blocked network apart from rejected credentials."""

import errno
import importlib
import inspect
import socket
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import requests
import urllib3
from azure.core.exceptions import ServiceRequestError
from botocore.exceptions import ClientError, EndpointConnectionError
from django.test import SimpleTestCase
from rest_framework import serializers

from apps.api.v1 import storage as storage_package
from apps.api.v1.storage.serializers import (
    STORAGE_AUTHENTICATION_ERROR,
    STORAGE_UNREACHABLE_ERROR,
    StorageCredentialWriteSerializerMixin,
    storage_validation_error,
)

CANARY = "provider-secret-canary"
LOGGER = "apps.api.v1.storage.serializers"


def raised(error, cause=None):
    """Return an exception carrying the implicit context a real SDK leaves."""
    try:
        if cause is None:
            raise error
        try:
            raise cause
        except BaseException:
            raise error
    except type(error) as caught:
        return caught


def provider_serializers():
    root = Path(storage_package.__file__).parent
    for path in sorted(root.glob("*/serializers.py")):
        module = importlib.import_module(
            f"apps.api.v1.storage.{path.parent.name}.serializers"
        )
        for _name, candidate in inspect.getmembers(module, inspect.isclass):
            if (
                candidate.__module__ == module.__name__
                and issubclass(candidate, StorageCredentialWriteSerializerMixin)
            ):
                yield path.parent.name, candidate


class StorageValidationErrorTests(SimpleTestCase):
    def _message(self, error):
        with self.assertLogs(LOGGER, "WARNING") as logs:
            result = storage_validation_error(error)
        self.assertNotIn(CANARY, "".join(logs.output))
        self.assertIn(type(error).__name__, logs.output[0])
        return str(result.detail[0])

    def test_blocked_network_is_reported_as_unreachable(self):
        refused = urllib3.exceptions.NewConnectionError(None, CANARY)
        azure = ServiceRequestError(CANARY, error=refused)
        for error in (
            raised(EndpointConnectionError(endpoint_url=CANARY), refused),
            raised(requests.exceptions.ConnectionError(CANARY), refused),
            azure,
            socket.gaierror(socket.EAI_AGAIN, CANARY),
            ConnectionRefusedError(CANARY),
            TimeoutError(CANARY),
            OSError(errno.EHOSTUNREACH, CANARY),
            OSError(errno.ENETUNREACH, CANARY),
        ):
            with self.subTest(error=type(error).__name__):
                self.assertEqual(self._message(error), STORAGE_UNREACHABLE_ERROR)

    def test_provider_rejections_still_ask_for_the_credentials(self):
        suppressed = ValueError(CANARY)
        suppressed.__context__ = ConnectionRefusedError()
        suppressed.__suppress_context__ = True
        for error in (
            ClientError({"Error": {"Code": "403", "Message": CANARY}}, "PutObject"),
            ValueError(CANARY),
            KeyError(CANARY),
            FileNotFoundError(errno.ENOENT, CANARY),
            requests.exceptions.SSLError(CANARY),
            suppressed,
        ):
            with self.subTest(error=type(error).__name__):
                self.assertEqual(self._message(error), STORAGE_AUTHENTICATION_ERROR)

    def test_a_cyclic_exception_chain_terminates(self):
        first, second = ValueError(), ValueError()
        first.__context__, second.__context__ = second, first
        self.assertEqual(self._message(first), STORAGE_AUTHENTICATION_ERROR)

    def test_every_credentialed_provider_uses_the_shared_classification(self):
        data = {
            "bucket_name": "probe-bucket",
            "namespace": "probenamespace",
            "endpoint": "probe.upcloudobjects.com",
            "region": SimpleNamespace(code="us-ashburn-1"),
            "prefix": "",
        }
        blocked = raised(
            EndpointConnectionError(endpoint_url=CANARY),
            urllib3.exceptions.NewConnectionError(None, CANARY),
        )
        providers = list(provider_serializers())
        self.assertEqual(len(providers), 21)
        for name, serializer_class in providers:
            for error, expected in (
                (blocked, STORAGE_UNREACHABLE_ERROR),
                (ValueError(CANARY), STORAGE_AUTHENTICATION_ERROR),
            ):
                with self.subTest(provider=name, expected=expected):
                    with (
                        mock.patch.object(
                            serializer_class.Meta.model, "validate", side_effect=error
                        ) as validate,
                        self.assertLogs(LOGGER, "WARNING"),
                        self.assertRaises(serializers.ValidationError) as caught,
                    ):
                        serializer_class(context={"encryption_key": b""}).validate(
                            dict(data)
                        )
                    validate.assert_called_once()
                    self.assertEqual(str(caught.exception.detail[0]), expected)
