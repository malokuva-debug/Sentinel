import asyncio
import json

import pytest

from backend.app.lab_http_transport_r1728 import bounded_loopback_get


async def _serve_once(response: bytes):
    async def handler(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(response)
        await writer.drain()
        writer.close()
        await writer.wait_closed()
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, f"http://127.0.0.1:{port}/__sentinel/canary/canary-aaaaaaaaaaaaaaaa"


def _kwargs(url):
    return dict(method="GET", url=url,
        headers={"Authorization": "Bearer synthetic-test-token", "Accept": "application/json"},
        allow_redirects=False, trust_env=False, verify_tls=True,
        cookie_jar=False, retries=0, timeout_seconds=5, max_response_bytes=16384)


@pytest.mark.asyncio
async def test_real_loopback_transport_reads_only_json_canary():
    body = json.dumps({"canary_id": "canary-aaaaaaaaaaaaaaaa"}).encode()
    response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body
    server, url = await _serve_once(response)
    try:
        result = await bounded_loopback_get(**_kwargs(url))
        assert result == {"status_code": 200, "json": {"canary_id": "canary-aaaaaaaaaaaaaaaa"}}
    finally:
        server.close(); await server.wait_closed()


@pytest.mark.asyncio
async def test_real_loopback_transport_does_not_follow_redirect():
    response = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    server, url = await _serve_once(response)
    try:
        result = await bounded_loopback_get(**_kwargs(url))
        assert result == {"status_code": 302, "json": None}
    finally:
        server.close(); await server.wait_closed()


@pytest.mark.asyncio
async def test_transport_rejects_public_origin_before_network():
    with pytest.raises(PermissionError):
        await bounded_loopback_get(**_kwargs("https://example.com/__sentinel/canary/canary-aaaaaaaaaaaaaaaa"))


@pytest.mark.asyncio
async def test_transport_rejects_policy_downgrade():
    args = _kwargs("http://127.0.0.1:9/test")
    args["trust_env"] = True
    with pytest.raises(ValueError):
        await bounded_loopback_get(**args)


@pytest.mark.asyncio
async def test_transport_rejects_oversized_response():
    body = b'{"canary_id":"' + b'a' * 17000 + b'"}'
    response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body
    server, url = await _serve_once(response)
    try:
        with pytest.raises(ValueError, match="16 KiB"):
            await bounded_loopback_get(**_kwargs(url))
    finally:
        server.close(); await server.wait_closed()


@pytest.mark.asyncio
async def test_end_to_end_two_synthetic_principals_over_real_loopback_http():
    from backend.app.lab_http_transport_r1728 import configure_httpx_lab_runtime
    from backend.app.security_integrations_r1727 import run_two_principal_lab_http_check, get_lab_http_runtime

    canary_a = "canary-aaaaaaaaaaaaaaaa"
    canary_b = "canary-bbbbbbbbbbbbbbbb"
    async def auth(principal):
        return "token-for-" + principal

    async def handler(reader, writer):
        request_line = await reader.readline()
        headers = {}
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b""):
                break
            if b":" in line:
                k, v = line.decode("latin1").split(":", 1)
                headers[k.lower()] = v.strip()
        path = request_line.decode("latin1").split(" ")[1]
        object_id = path.rsplit("/", 1)[-1]
        principal = headers.get("authorization", "").removeprefix("Bearer token-for-")
        own = (principal == "synthetic:alice" and object_id == canary_a) or (principal == "synthetic:bob" and object_id == canary_b)
        if own:
            body = json.dumps({"canary_id": object_id}).encode()
            status = b"200 OK"
            content_type = b"application/json"
        else:
            body = b""
            status = b"404 Not Found"
            content_type = b"application/json"
        writer.write(b"HTTP/1.1 " + status + b"\r\nContent-Type: " + content_type + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        await writer.drain(); writer.close(); await writer.wait_closed()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    configure_httpx_lab_runtime(auth_resolver=auth)
    try:
        runtime = get_lab_http_runtime()
        assert runtime is not None
        result = await run_two_principal_lab_http_check(
            environment="isolated_lab", isolated_lab=True,
            registered_identifier="127.0.0.1", registered_origin=f"http://127.0.0.1:{port}",
            principal_a="synthetic:alice", principal_b="synthetic:bob",
            canary_a=canary_a, canary_b=canary_b,
            auth_resolver=runtime["auth_resolver"], requester=runtime["requester"])
        assert result["status"] == "matrix_passed"
        assert result["requests_sent"] == 4
        assert result["authorization_violations"] == 0
    finally:
        server.close(); await server.wait_closed()
        from backend.app.security_integrations_r1727 import _LAB_RUNTIME
        _LAB_RUNTIME.clear()


@pytest.mark.asyncio
async def test_real_loopback_https_verifies_deployment_managed_test_ca(tmp_path):
    """HTTPS acceptance proves CA trust and IP SAN validation without verify=False."""
    import datetime as dt
    import ipaddress
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SENTINEL disposable test CA")])
    ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .sign(ca_key, hashes.SHA256()))

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    leaf_cert = (x509.CertificateBuilder().subject_name(leaf_name).issuer_name(ca_name)
        .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256()))

    ca_path = tmp_path / "test-ca.pem"
    cert_path = tmp_path / "server-cert.pem"
    key_path = tmp_path / "server-key.pem"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))

    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(str(cert_path), str(key_path))
    body = b'{"canary_id":"canary-aaaaaaaaaaaaaaaa"}'

    async def handler(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=server_context)
    port = server.sockets[0].getsockname()[1]
    args = _kwargs(f"https://127.0.0.1:{port}/__sentinel/canary/canary-aaaaaaaaaaaaaaaa")
    from backend.app.lab_http_transport_r1728 import configure_httpx_lab_runtime
    from backend.app.security_integrations_r1727 import get_lab_http_runtime, _LAB_RUNTIME
    async def issuer(_principal):
        return "deployment-issued-synthetic-test-token"
    configure_httpx_lab_runtime(auth_resolver=issuer, ca_bundle=str(ca_path))
    runtime = get_lab_http_runtime()
    assert runtime is not None
    try:
        result = await runtime["requester"](**args)
        assert result == {"status_code": 200, "json": {"canary_id": "canary-aaaaaaaaaaaaaaaa"}}
    finally:
        _LAB_RUNTIME.clear()
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_registered_runtime_callbacks_are_the_callbacks_used_by_lab_check():
    from backend.app.lab_http_transport_r1728 import configure_httpx_lab_runtime
    from backend.app.security_integrations_r1727 import get_lab_http_runtime, run_two_principal_lab_http_check, _LAB_RUNTIME

    _LAB_RUNTIME.clear()
    assert get_lab_http_runtime() is None
    canary_a, canary_b = "canary-aaaaaaaaaaaaaaaa", "canary-bbbbbbbbbbbbbbbb"
    async def issuer(principal):
        return "token-for-" + principal

    async def handler(reader, writer):
        request_line = await reader.readline()
        headers = {}
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b""):
                break
            if b":" in line:
                key, value = line.decode("latin1").split(":", 1)
                headers[key.lower()] = value.strip()
        object_id = request_line.decode("latin1").split(" ")[1].rsplit("/", 1)[-1]
        principal = headers.get("authorization", "").removeprefix("Bearer token-for-")
        allowed = ((principal == "synthetic:alice" and object_id == canary_a) or
                   (principal == "synthetic:bob" and object_id == canary_b))
        body = json.dumps({"canary_id": object_id}).encode() if allowed else b""
        status = b"200 OK" if allowed else b"404 Not Found"
        writer.write(b"HTTP/1.1 " + status + b"\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    configure_httpx_lab_runtime(auth_resolver=issuer)
    runtime = get_lab_http_runtime()
    assert runtime is not None
    try:
        result = await run_two_principal_lab_http_check(
            environment="isolated_lab", isolated_lab=True,
            registered_identifier="127.0.0.1", registered_origin=f"http://127.0.0.1:{port}",
            principal_a="synthetic:alice", principal_b="synthetic:bob",
            canary_a=canary_a, canary_b=canary_b,
            auth_resolver=runtime["auth_resolver"], requester=runtime["requester"])
        assert result["status"] == "matrix_passed"
        assert result["requests_sent"] == 4
        assert result["authorization_violations"] == 0
    finally:
        server.close()
        await server.wait_closed()
        _LAB_RUNTIME.clear()
