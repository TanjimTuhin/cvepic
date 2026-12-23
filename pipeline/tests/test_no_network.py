"""The autouse fixture in conftest.py blocks every outgoing connection."""

import socket

import pytest
import requests


def test_socket_connect_is_blocked():
    with pytest.raises(RuntimeError, match="network"):
        socket.create_connection(("example.org", 443), timeout=1)


def test_requests_is_blocked():
    with pytest.raises((RuntimeError, requests.ConnectionError)):
        requests.get("https://example.org", timeout=1)
