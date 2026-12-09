"""
Mock LDAPv3 server for testing core/ldap_protocol.py without a live AD/389DS
target. Deliberately hand-parses just enough of the incoming PDU (op tag +
credentials) to decide how to respond — it does NOT reuse Agent389's own
BER encoder for the *request-parsing* side, specifically so the test isn't
circular (client encodes with our encoder, server decodes independently).
Responses ARE built with a small local encoder mirroring RFC 4511 shapes,
since hand-writing every response byte-for-byte adds no real verification
value once the request-side parsing is independently implemented.

Modes (set via `signing_enforced` / `anon_allowed` / `valid_creds`):
  - anonymous bind accepted or rejected
  - simple bind: valid creds -> success, known-wrong -> invalidCredentials,
    any other DN when signing_enforced=True -> strongerAuthRequired (8)
  - RootDSE search returns a canned attribute set
  - StartTLS: advertised or not, per config
  - Generic search: returns canned directory entries including one object
    carrying a synthetic nTSecurityDescriptor blob for ACL-parser testing
"""

from __future__ import annotations

import socket
import ssl
import struct
import tempfile
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    k = (n.bit_length() + 7) // 8
    return bytes([0x80 | k]) + n.to_bytes(k, "big")


def _tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(val)) + val


def _int(v: int) -> bytes:
    if v == 0:
        return _tlv(0x02, b"\x00")
    out = bytearray()
    x = v
    while x:
        out.insert(0, x & 0xFF)
        x >>= 8
    if out[0] & 0x80:
        out.insert(0, 0)
    return _tlv(0x02, bytes(out))


def _enum(v: int) -> bytes:
    """ENUMERATED (universal tag 10 / 0x0A) — RFC 4511 LDAPResult.resultCode
    is ENUMERATED, not INTEGER. Real servers use 0x0A; encoding it correctly
    here (rather than reusing _int()'s 0x02 tag) keeps this mock server's
    byte shapes honest so client-side parsing is validated against
    spec-correct bytes, not accidentally-consistent wrong ones."""
    if v == 0:
        return _tlv(0x0A, b"\x00")
    out = bytearray()
    x = v
    while x:
        out.insert(0, x & 0xFF)
        x >>= 8
    if out[0] & 0x80:
        out.insert(0, 0)
    return _tlv(0x0A, bytes(out))


def _octstr(s) -> bytes:
    b = s if isinstance(s, bytes) else s.encode()
    return _tlv(0x04, b)


def _read_len(data: bytes, off: int) -> Tuple[int, int]:
    first = data[off]
    if first < 0x80:
        return first, off + 1
    n = first & 0x7F
    return int.from_bytes(data[off + 1:off + 1 + n], "big"), off + 1 + n


def _read_tlv(data: bytes, off: int) -> Tuple[int, bytes, int]:
    tag = data[off]
    length, vstart = _read_len(data, off + 1)
    return tag, data[vstart:vstart + length], vstart + length


@dataclass
class MockDirEntry:
    dn: str
    attrs: Dict[str, List[bytes]]


class MockLDAPServer:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        anon_allowed: bool = True,
        signing_enforced: bool = False,
        starttls_available: bool = True,
        valid_creds: Optional[Tuple[str, str]] = None,
    ):
        self.host = host
        self.port = port
        self.anon_allowed = anon_allowed
        self.signing_enforced = signing_enforced
        self.starttls_available = starttls_available
        self.valid_creds = valid_creds or ("cn=admin,dc=corp,dc=test", "SuperSecret123!")
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self.entries: List[MockDirEntry] = self._build_directory()

    def _build_directory(self) -> List[MockDirEntry]:
        # Synthetic security descriptor: a minimal but structurally valid
        # SELF-RELATIVE security descriptor with one ACE granting
        # GenericAll (0x10000000) to a low-priv SID, for ACL-parser testing.
        # Structure per MS-DTYP 2.4.6 (SECURITY_DESCRIPTOR, self-relative).
        sd = _build_synthetic_security_descriptor()
        return [
            MockDirEntry("dc=corp,dc=test", {
                "objectClass": [b"domain"],
                "ms-DS-MachineAccountQuota": [b"10"],
            }),
            MockDirEntry("cn=Domain Admins,cn=Users,dc=corp,dc=test", {
                "objectClass": [b"group"],
                "member": [b"cn=jdoe,cn=Users,dc=corp,dc=test"],
                "nTSecurityDescriptor": [sd],
            }),
            MockDirEntry("cn=jdoe,cn=Users,dc=corp,dc=test", {
                "objectClass": [b"user"],
                "sAMAccountName": [b"jdoe"],
                "servicePrincipalName": [b"HTTP/app01.corp.test"],
                "userAccountControl": [b"512"],
            }),
            MockDirEntry("cn=svc-backup,cn=Users,dc=corp,dc=test", {
                "objectClass": [b"user"],
                "sAMAccountName": [b"svc-backup"],
                "userAccountControl": [b"4260352"],  # DONT_REQ_PREAUTH bit set
            }),
        ]

    # ---- lifecycle -------------------------------------------------------

    def start(self) -> int:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(5)
        self.port = self._sock.getsockname()[1]
        self._running = True
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._running = False
        try:
            if self._sock:
                self._sock.close()
        except Exception:
            pass

    def _accept_loop(self) -> None:
        while self._running:
            try:
                self._sock.settimeout(0.5)
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        conn.settimeout(5.0)
        try:
            while True:
                data = conn.recv(8192)
                if not data:
                    return
                resp = self._dispatch(data)
                if resp:
                    conn.sendall(resp)
        except (socket.timeout, ConnectionResetError, OSError):
            return
        finally:
            try:
                conn.close()
            except Exception:
                pass

    # ---- request dispatch --------------------------------------------

    def _dispatch(self, data: bytes) -> bytes:
        try:
            if data[0] != 0x30:
                return b""
            _, off = _read_len(data, 1)
            if data[off] != 0x02:
                return b""
            _, msgid_bytes, off = _read_tlv(data, off)
            msgid = int.from_bytes(msgid_bytes, "big") if msgid_bytes else 1
            op_tag = data[off]

            if op_tag == 0x60:  # BindRequest
                return self._handle_bind(data, off, msgid)
            if op_tag == 0x63:  # SearchRequest
                return self._handle_search(data, off, msgid)
            if op_tag == 0x77:  # ExtendedRequest (StartTLS)
                return self._handle_extended(data, off, msgid)
        except Exception:
            return b""
        return b""

    def _handle_bind(self, data: bytes, off: int, msgid: int) -> bytes:
        _, body_start = _read_len(data, off + 1)
        p = body_start
        # version INTEGER
        _, _, p = _read_tlv(data, p)
        # name OCTET STRING
        _, dn_bytes, p = _read_tlv(data, p)
        dn = dn_bytes.decode("utf-8", errors="replace")
        # authentication choice: simple = context tag 0x80
        auth_tag = data[p]
        _, pw_bytes, p = _read_tlv(data, p)
        pw = pw_bytes.decode("utf-8", errors="replace")

        if auth_tag == 0x80 and dn == "" and pw == "":
            # anonymous bind
            rc = 0 if self.anon_allowed else 53
        elif (dn, pw) == self.valid_creds:
            rc = 0
        else:
            if self.signing_enforced:
                rc = 8  # strongerAuthRequired
            else:
                rc = 49  # invalidCredentials

        return self._bind_response(msgid, rc)

    def _handle_extended(self, data: bytes, off: int, msgid: int) -> bytes:
        rc = 0 if self.starttls_available else 2
        body = _enum(rc) + _octstr("") + _octstr("")
        ext_resp = _tlv(0x78, body)
        return _tlv(0x30, _int(msgid) + ext_resp)

    def _handle_search(self, data: bytes, off: int, msgid: int) -> bytes:
        _, body_start = _read_len(data, off + 1)
        p = body_start
        _, base_dn_bytes, p = _read_tlv(data, p)
        base_dn = base_dn_bytes.decode("utf-8", errors="replace")

        out = bytearray()
        if base_dn == "":
            # RootDSE
            entry_attrs = {
                "supportedLDAPVersion": [b"3"],
                "vendorName": [b"MockLDAP389"],
                "defaultNamingContext": [b"dc=corp,dc=test"],
                "namingContexts": [b"dc=corp,dc=test"],
                "supportedSASLMechanisms": [b"PLAIN", b"LOGIN"],
            }
            out += self._search_result_entry(msgid, "", entry_attrs)
        else:
            for e in self.entries:
                if base_dn.lower() in e.dn.lower() or base_dn.lower() == "dc=corp,dc=test":
                    out += self._search_result_entry(msgid, e.dn, e.attrs)
        out += self._search_result_done(msgid, 0)
        return bytes(out)

    # ---- response builders ------------------------------------------

    def _bind_response(self, msgid: int, rc: int, diag: str = "") -> bytes:
        body = _enum(rc) + _octstr("") + _octstr(diag)
        bind_resp = _tlv(0x61, body)
        return _tlv(0x30, _int(msgid) + bind_resp)

    def _search_result_entry(self, msgid: int, dn: str, attrs: Dict[str, List[bytes]]) -> bytes:
        attr_seqs = bytearray()
        for name, values in attrs.items():
            vals_set = b"".join(_octstr(v) for v in values)
            attr_seqs += _tlv(0x30, _octstr(name) + _tlv(0x31, vals_set))
        body = _octstr(dn) + _tlv(0x30, bytes(attr_seqs))
        entry = _tlv(0x64, body)
        return _tlv(0x30, _int(msgid) + entry)

    def _search_result_done(self, msgid: int, rc: int) -> bytes:
        body = _enum(rc) + _octstr("") + _octstr("")
        done = _tlv(0x65, body)
        return _tlv(0x30, _int(msgid) + done)


def _build_synthetic_security_descriptor() -> bytes:
    """
    Builds a minimal, structurally-valid self-relative SECURITY_DESCRIPTOR
    (MS-DTYP 2.4.6) with a DACL containing one ACE granting GenericAll
    (mask 0x10000000) to a synthetic low-privilege SID
    (S-1-5-21-1111111111-2222222222-3333333333-1105), so the ACL-analysis
    module has something structurally real to parse and flag in tests.
    """
    def sid_bytes(revision: int, authority: int, sub_authorities: List[int]) -> bytes:
        out = bytearray()
        out.append(revision)
        out.append(len(sub_authorities))
        out += authority.to_bytes(6, "big")
        for sa in sub_authorities:
            out += sa.to_bytes(4, "little")
        return bytes(out)

    owner_sid = sid_bytes(1, 5, [21, 1111111111, 2222222222, 3333333333, 512])   # Domain Admins
    group_sid = sid_bytes(1, 5, [21, 1111111111, 2222222222, 3333333333, 512])
    trustee_sid = sid_bytes(1, 5, [21, 1111111111, 2222222222, 3333333333, 1105])  # low-priv user

    # ACE: ACCESS_ALLOWED_ACE_TYPE(0x00), flags 0x00, mask GenericAll, sid
    ace_mask = (0x10000000).to_bytes(4, "little")  # GENERIC_ALL
    ace_body = ace_mask + trustee_sid
    ace_size = 4 + len(ace_body)  # type(1)+flags(1)+size(2) + body
    ace = bytes([0x00, 0x00]) + ace_size.to_bytes(2, "little") + ace_body

    acl_ace_count = 1
    acl_size = 8 + len(ace)  # ACL header is 8 bytes
    acl = (
        bytes([0x02, 0x00])  # ACL revision, sbz1
        + acl_size.to_bytes(2, "little")
        + acl_ace_count.to_bytes(2, "little")
        + bytes([0x00, 0x00])  # sbz2
        + ace
    )

    header_size = 20
    off_owner = header_size
    off_group = off_owner + len(owner_sid)
    off_dacl = off_group + len(group_sid)

    control = 0x8004  # SE_DACL_PRESENT | SE_SELF_RELATIVE
    header = (
        bytes([1, 0])  # revision, sbz1
        + control.to_bytes(2, "little")
        + off_owner.to_bytes(4, "little")
        + off_group.to_bytes(4, "little")
        + (0).to_bytes(4, "little")  # sacl offset = 0 (none)
        + off_dacl.to_bytes(4, "little")
    )
    return header + owner_sid + group_sid + acl
