"""Mutual TLS for loopback interoperability fixtures."""

import ssl


def tls_context(directory, serving, alpn):
    purpose = ssl.Purpose.CLIENT_AUTH if serving else ssl.Purpose.SERVER_AUTH
    local, remote = ("server", "client") if serving else ("client", "server")
    context = ssl.create_default_context(purpose, cafile=str(directory / f"{remote}.pem"))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(directory / f"{local}.pem", directory / f"{local}-key.pem")
    context.set_alpn_protocols([alpn])
    return context
