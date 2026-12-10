from __future__ import annotations

import re

from app.services.vps.certificates import discover_certificates
from app.services.vps.ssh import CommandResult

_IN_RE = re.compile(r"-in ([^ ]+) -noout")


class _DiscoverySession:
    """按命令返回固定输出，模拟证书扫描所需的 SSH 交互。"""

    def __init__(self, pairs: list[tuple[str, str]], metadata: dict[str, str]) -> None:
        self.pairs = pairs
        self.metadata = metadata
        self.commands: list[str] = []

    def run(self, command: str, timeout: float = 120.0, **_kwargs):
        self.commands.append(command)
        if command.startswith("for root in"):
            stdout = "".join(f"{cert}|{key}\n" for cert, key in self.pairs)
            return CommandResult(exit_code=0, stdout=stdout, stderr="")
        if command.startswith("test -r "):
            return CommandResult(exit_code=0, stdout="", stderr="")
        match = _IN_RE.search(command)
        cert_path = match.group(1) if match else ""
        if "-ext subjectAltName" in command:
            domain = self.metadata.get(cert_path, "")
            return CommandResult(
                exit_code=0,
                stdout=f"X509v3 Subject Alternative Name:\n    DNS:{domain}\n",
                stderr="",
            )
        if command.startswith("openssl x509"):
            domain = self.metadata.get(cert_path, "")
            return CommandResult(
                exit_code=0,
                stdout=(
                    f"subject=CN = {domain}\n"
                    "issuer=C = US, O = Let's Encrypt, CN = R12\n"
                    "notBefore=Nov 12 07:34:27 2026 GMT\n"
                    "notAfter=Feb 10 07:34:26 2027 GMT\n"
                    "SHA256 Fingerprint=AA:BB:CC\n"
                ),
                stderr="",
            )
        return CommandResult(exit_code=0, stdout="", stderr="")


def test_discover_certificates_parses_acme_and_certbot_pairs() -> None:
    pairs = [
        (
            "/etc/proxyhub/certs/alpha.example.com/fullchain.pem",
            "/etc/proxyhub/certs/alpha.example.com/privkey.pem",
        ),
        (
            "/opt/proxyhub/acme/home/beta.example.com_ecc/fullchain.cer",
            "/opt/proxyhub/acme/home/beta.example.com_ecc/beta.example.com.key",
        ),
    ]
    session = _DiscoverySession(
        pairs,
        {
            pairs[0][0]: "alpha.example.com",
            pairs[1][0]: "beta.example.com",
        },
    )

    discovered = discover_certificates(session)

    assert [item.domain for item in discovered] == [
        "alpha.example.com",
        "beta.example.com",
    ]
    assert discovered[0].cert_path == pairs[0][0]
    assert discovered[1].key_path.endswith("beta.example.com.key")
    assert all(item.fingerprint == "AA:BB:CC" for item in discovered)


def test_discover_certificates_keeps_first_entry_per_domain() -> None:
    pairs = [
        (
            "/etc/proxyhub/certs/gamma.example.com/fullchain.pem",
            "/etc/proxyhub/certs/gamma.example.com/privkey.pem",
        ),
        (
            "/opt/proxyhub/acme/home/gamma.example.com_ecc/fullchain.cer",
            "/opt/proxyhub/acme/home/gamma.example.com_ecc/gamma.example.com.key",
        ),
    ]
    session = _DiscoverySession(pairs, {pairs[0][0]: "gamma.example.com", pairs[1][0]: "gamma.example.com"})

    discovered = discover_certificates(session)

    assert len(discovered) == 1
    assert discovered[0].cert_path == pairs[0][0]


def test_discover_certificates_ignores_unreadable_entries() -> None:
    session = _DiscoverySession([], {})

    assert discover_certificates(session) == []
