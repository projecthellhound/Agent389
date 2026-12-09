"""
Agent389 v16 — core/ldap_protocol.py
=====================================
Raw-socket LDAPv3 BER protocol layer. No dependency on python-ldap / ldap3 —
this is a deliberate portability choice inherited from Agent389 v15, kept
because it lets Phase 2 run in any environment without an install step.

What changed vs v15's LDAPPacketBuilder/LDAPResponseParser (audit Part 1/6):
  [FIX] BER length encoding now supports arbitrary length (long-form, up to
        4 length-octets), not just the 2-byte cap in v15's _ber_len(). This
        is required for SearchResultEntry parsing in the new domain-enum
        module (item 10) and ACL/security-descriptor attributes (item 11),
        which routinely exceed 65535 bytes are NOT expected, but exceed the
        255-byte single-octet cap constantly (a single group's `member`
        attribute list, a security descriptor blob, etc).
  [NEW] SearchRequest builder now accepts an arbitrary filter + attribute
        list + scope, not just the two hardcoded RootDSE/schema shapes.
  [NEW] SearchResultEntry / SearchResultDone parsing (v15 only parsed
        BindResponse; search results were never decoded at all).
  [NEW] StartTLS extended operation (roadmap P1 item 8).
  [NEW] test_signing_requirement() — roadmap P1 item 7, ported from the
        ldap-scanner idea (Part 5 of the audit): attempt an unsigned simple
        bind with syntactically-valid-but-wrong credentials over a
        non-TLS socket and classify signing enforcement from the result.
"""

from __future__ import annotations

import socket
import ssl
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# BER primitives — long-form length encoding (arbitrary size)
# ---------------------------------------------------------------------------

class BER:
    """Stateless BER TLV encode/decode helpers. Long-form length only where
    needed; short-form (<0x80) used automatically for small values."""

    @staticmethod
    def encode_len(length: int) -> bytes:
        if length < 0x80:
            return bytes([length])
        # long form: 0x80 | num_octets, followed by big-endian length octets
        n = (length.bit_length() + 7) // 8
        return bytes([0x80 | n]) + length.to_bytes(n, "big")

    @staticmethod
    def tlv(tag: int, value: bytes) -> bytes:
        return bytes([tag]) + BER.encode_len(len(value)) + value

    @staticmethod
    def integer(value: int) -> bytes:
        if value == 0:
            return BER.tlv(0x02, b"\x00")
        neg = value < 0
        v = abs(value)
        out = bytearray()
        while v:
            out.insert(0, v & 0xFF)
            v >>= 8
        if out[0] & 0x80 and not neg:
            out.insert(0, 0x00)
        return BER.tlv(0x02, bytes(out))

    @staticmethod
    def octet_string(value: str) -> bytes:
        return BER.tlv(0x04, value.encode("utf-8", errors="replace"))

    @staticmethod
    def boolean(value: bool) -> bytes:
        return BER.tlv(0x01, b"\xff" if value else b"\x00")

    @staticmethod
    def read_len(data: bytes, offset: int) -> Tuple[int, int]:
        """Returns (length, new_offset) reading a BER length field starting
        at `offset` (offset points at the length octet, not the tag)."""
        first = data[offset]
        if first < 0x80:
            return first, offset + 1
        n = first & 0x7F
        if n == 0:
            raise ValueError("indefinite-length BER not supported")
        length = int.from_bytes(data[offset + 1:offset + 1 + n], "big")
        return length, offset + 1 + n

    @staticmethod
    def read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
        """Returns (tag, value_bytes, offset_after_value)."""
        tag = data[offset]
        length, val_start = BER.read_len(data, offset + 1)
        value = data[val_start:val_start + length]
        return tag, value, val_start + length


# ---------------------------------------------------------------------------
# Result codes (RFC 4511 §4.1.9, subset relevant to our probes)
# ---------------------------------------------------------------------------

RESULT_SUCCESS          = 0
RESULT_OPERATIONS_ERROR = 1
RESULT_PROTOCOL_ERROR   = 2
RESULT_AUTH_METHOD_NOT_SUPPORTED = 7
RESULT_STRONGER_AUTH_REQUIRED    = 8   # <-- key result code for signing check
RESULT_NO_SUCH_OBJECT   = 32
RESULT_INVALID_CREDS    = 49
RESULT_INSUFF_ACCESS    = 50
RESULT_UNAVAILABLE      = 52
RESULT_UNWILLING        = 53
RESULT_UNKNOWN          = -1

RESULT_NAMES = {
    0: "success", 1: "operationsError", 2: "protocolError",
    7: "authMethodNotSupported", 8: "strongerAuthRequired",
    32: "noSuchObject", 49: "invalidCredentials",
    50: "insufficientAccessRights", 52: "unavailable", 53: "unwillingToPerform",
}


# ---------------------------------------------------------------------------
# PDU builders
# ---------------------------------------------------------------------------

class LDAPPacketBuilder:
    """Builds raw LDAPv3 PDUs. Tags: BindRequest=0x60, BindResponse=0x61,
    SearchRequest=0x63, SearchResultEntry=0x64, SearchResultDone=0x65,
    ExtendedRequest=0x77, ExtendedResponse=0x78."""

    @staticmethod
    def anonymous_bind(msg_id: int = 1) -> bytes:
        version = BER.integer(3)
        dn      = BER.octet_string("")
        simple  = BER.tlv(0x80, b"")
        req     = BER.tlv(0x60, version + dn + simple)
        return BER.tlv(0x30, BER.integer(msg_id) + req)

    @staticmethod
    def simple_bind(bind_dn: str, password: str, msg_id: int = 1) -> bytes:
        version = BER.integer(3)
        dn      = BER.octet_string(bind_dn)
        simple  = BER.tlv(0x80, password.encode("utf-8", errors="replace"))
        req     = BER.tlv(0x60, version + dn + simple)
        return BER.tlv(0x30, BER.integer(msg_id) + req)

    @staticmethod
    def search_request(
        base_dn: str,
        scope: int,               # 0=base, 1=onelevel, 2=subtree
        filter_str: bytes,        # pre-encoded filter TLV (see build_present_filter/build_equality_filter)
        attributes: List[str],
        msg_id: int,
        size_limit: int = 1000,
        time_limit: int = 15,
        deref: int = 0,
    ) -> bytes:
        base   = BER.octet_string(base_dn)
        sc     = BER.integer(scope)
        dr     = BER.integer(deref)
        sl     = BER.integer(size_limit)
        tl     = BER.integer(time_limit)
        types_only = BER.boolean(False)
        attr_list  = b"".join(BER.octet_string(a) for a in attributes)
        attrs_seq  = BER.tlv(0x30, attr_list)
        body = base + sc + dr + sl + tl + types_only + filter_str + attrs_seq
        req  = BER.tlv(0x63, body)
        return BER.tlv(0x30, BER.integer(msg_id) + req)

    @staticmethod
    def build_present_filter(attr: str) -> bytes:
        """(attr=*)  — context tag 0x87"""
        return BER.tlv(0x87, attr.encode())

    @staticmethod
    def build_equality_filter(attr: str, value: str) -> bytes:
        """(attr=value) — context tag 0xA3, SEQUENCE of attr, value"""
        inner = BER.octet_string(attr) + BER.octet_string(value)
        return BER.tlv(0xA3, inner)

    @staticmethod
    def build_and_filter(*sub_filters: bytes) -> bytes:
        """(&(f1)(f2)...) — context tag 0xA0"""
        return BER.tlv(0xA0, b"".join(sub_filters))

    @staticmethod
    def rootdse_search(msg_id: int = 2) -> bytes:
        attrs = [
            "supportedLDAPVersion", "vendorName", "vendorVersion",
            "namingContexts", "defaultNamingContext", "dnsHostName",
            "forestFunctionality", "domainFunctionality",
            "supportedSASLMechanisms", "subschemaSubentry", "supportedControl",
        ]
        filt = LDAPPacketBuilder.build_present_filter("objectClass")
        return LDAPPacketBuilder.search_request(
            "", 0, filt, attrs, msg_id, size_limit=10, time_limit=5,
        )

    @staticmethod
    def schema_search(subschema_dn: str, msg_id: int = 3) -> bytes:
        filt = LDAPPacketBuilder.build_present_filter("objectClass")
        return LDAPPacketBuilder.search_request(
            subschema_dn, 0, filt, ["attributeTypes", "objectClasses"],
            msg_id, size_limit=1, time_limit=10,
        )

    @staticmethod
    def extended_request(request_name_oid: str, msg_id: int) -> bytes:
        """ExtendedRequest — used here for StartTLS (OID
        1.3.6.1.4.1.1466.20037). context tag 0x80 = requestName."""
        name = BER.tlv(0x80, request_name_oid.encode())
        req  = BER.tlv(0x77, name)
        return BER.tlv(0x30, BER.integer(msg_id) + req)


STARTTLS_OID = "1.3.6.1.4.1.1466.20037"


# ---------------------------------------------------------------------------
# PDU parsers
# ---------------------------------------------------------------------------

class LDAPResponseParser:

    @staticmethod
    def parse_bind_response(data: bytes) -> Dict[str, Any]:
        result = {
            "result_code": -1, "result_name": "unknown",
            "matched_dn": "", "diagnostic_message": "", "success": False,
            "raw_hex": data[:32].hex() if data else "",
        }
        try:
            if not data or len(data) < 7 or data[0] != 0x30:
                return result
            _, offset = BER.read_len(data, 1)
            # msgid INTEGER
            if data[offset] != 0x02:
                return result
            _, _, offset = BER.read_tlv(data, offset)
            if data[offset] != 0x61:
                return result
            body_len, val_start = BER.read_len(data, offset + 1)
            offset = val_start
            if data[offset] not in (0x02, 0x0A):
                return result
            tag, rc_bytes, offset = BER.read_tlv(data, offset)
            rc = int.from_bytes(rc_bytes, "big") if rc_bytes else 0
            result["result_code"] = rc
            result["result_name"] = RESULT_NAMES.get(rc, f"code_{rc}")
            result["success"] = (rc == 0)
            if offset < len(data) and data[offset] == 0x04:
                _, dn_bytes, offset = BER.read_tlv(data, offset)
                result["matched_dn"] = dn_bytes.decode("utf-8", errors="replace")
            if offset < len(data) and data[offset] == 0x04:
                _, msg_bytes, offset = BER.read_tlv(data, offset)
                result["diagnostic_message"] = msg_bytes.decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001 — defensive parse, never raise
            result["parse_error"] = str(exc)
        return result

    @staticmethod
    def parse_extended_response(data: bytes) -> Dict[str, Any]:
        """Parses an ExtendedResponse (tag 0x78) — used for StartTLS reply."""
        result = {"result_code": -1, "success": False}
        try:
            if not data or data[0] != 0x30:
                return result
            _, offset = BER.read_len(data, 1)
            if data[offset] != 0x02:
                return result
            _, _, offset = BER.read_tlv(data, offset)
            if data[offset] != 0x78:
                return result
            _, val_start = BER.read_len(data, offset + 1)
            offset = val_start
            if data[offset] in (0x0A, 0x02):  # ENUMERATED (spec) or INTEGER (tolerant)
                _, rc_bytes, offset = BER.read_tlv(data, offset)
                rc = int.from_bytes(rc_bytes, "big") if rc_bytes else 0
                result["result_code"] = rc
                result["success"] = (rc == 0)
        except Exception as exc:  # noqa: BLE001
            result["parse_error"] = str(exc)
        return result

    @staticmethod
    def parse_search_results(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Parses one or more concatenated LDAPMessage PDUs containing
        SearchResultEntry (0x64) and terminating SearchResultDone (0x65).
        Returns (entries, done_info). Each entry: {"dn": str,
        "attributes": {name: [values]}}.
        Tolerant of partial/truncated buffers — stops cleanly rather than
        raising, since real-world reads may not align on message boundaries.
        """
        entries: List[Dict[str, Any]] = []
        done_info: Dict[str, Any] = {"result_code": -1, "success": False}
        offset = 0
        n = len(data)
        while offset < n:
            try:
                if data[offset] != 0x30:
                    break
                msg_len, msg_val_start = BER.read_len(data, offset + 1)
                msg_end = msg_val_start + msg_len
                if msg_end > n:
                    break  # incomplete trailing message — stop, don't crash
                pos = msg_val_start
                # msgid
                if data[pos] != 0x02:
                    offset = msg_end
                    continue
                _, _, pos = BER.read_tlv(data, pos)
                op_tag = data[pos]

                if op_tag == 0x64:  # SearchResultEntry
                    _, op_len_end = BER.read_len(data, pos + 1)
                    entry_body_end = msg_end
                    p = op_len_end
                    if data[p] != 0x04:
                        offset = msg_end
                        continue
                    _, dn_bytes, p = BER.read_tlv(data, p)
                    dn = dn_bytes.decode("utf-8", errors="replace")
                    attrs: Dict[str, List[str]] = {}
                    if p < entry_body_end and data[p] == 0x30:
                        _, attrs_seq_end = BER.read_len(data, p + 1)
                        ap = attrs_seq_end
                        while ap < entry_body_end and data[ap] == 0x30:
                            _, av_end = BER.read_len(data, ap + 1)
                            avp = av_end
                            if data[avp] != 0x04:
                                break
                            _, name_bytes, avp = BER.read_tlv(data, avp)
                            attr_name = name_bytes.decode("utf-8", errors="replace")
                            values: List[str] = []
                            if avp < entry_body_end and data[avp] == 0x31:  # SET
                                set_len, set_val_start = BER.read_len(data, avp + 1)
                                set_body_end = set_val_start + set_len
                                vp = set_val_start
                                while vp < set_body_end:
                                    if data[vp] != 0x04:
                                        break
                                    _, v_bytes, vp = BER.read_tlv(data, vp)
                                    try:
                                        values.append(v_bytes.decode("utf-8"))
                                    except UnicodeDecodeError:
                                        values.append(v_bytes.hex())
                                avp = set_body_end
                            attrs.setdefault(attr_name, []).extend(values)
                            ap = avp
                    entries.append({"dn": dn, "attributes": attrs})

                elif op_tag == 0x65:  # SearchResultDone
                    _, ln_end = BER.read_len(data, pos + 1)
                    p = ln_end
                    if data[p] == 0x0A or data[p] == 0x02:
                        _, rc_bytes, p = BER.read_tlv(data, p)
                        rc = int.from_bytes(rc_bytes, "big") if rc_bytes else 0
                        done_info["result_code"] = rc
                        done_info["result_name"] = RESULT_NAMES.get(rc, f"code_{rc}")
                        done_info["success"] = (rc == 0)

                offset = msg_end
            except Exception:  # noqa: BLE001 — defensive; stop parsing, keep what we have
                break
        return entries, done_info


# ---------------------------------------------------------------------------
# High-level socket client
# ---------------------------------------------------------------------------

@dataclass
class LDAPConnectResult:
    connected: bool
    host: str
    port: int
    error: Optional[str] = None


class LDAPClient:
    """Thin wrapper around a raw TCP socket doing LDAPv3 request/response.
    One socket per logical operation-sequence (bind, then optional search)
    to keep the state machine simple and avoid message-id bookkeeping bugs."""

    def __init__(self, host: str, port: int = 389, timeout: float = 6.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self._sock: Optional[socket.socket] = None

    def connect(self) -> LDAPConnectResult:
        try:
            self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            return LDAPConnectResult(True, self.host, self.port)
        except Exception as exc:  # noqa: BLE001
            return LDAPConnectResult(False, self.host, self.port, error=str(exc))

    def close(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except Exception:  # noqa: BLE001
                pass
            self._sock = None

    def _send_recv(self, pdu: bytes, recv_size: int = 8192) -> bytes:
        assert self._sock is not None, "call connect() first"
        self._sock.sendall(pdu)
        chunks = []
        self._sock.settimeout(self.timeout)
        try:
            while True:
                chunk = self._sock.recv(recv_size)
                if not chunk:
                    break
                chunks.append(chunk)
                if len(chunk) < recv_size:
                    break
        except socket.timeout:
            pass
        return b"".join(chunks)

    # ---- Operations ----------------------------------------------------

    def anonymous_bind(self) -> Dict[str, Any]:
        pdu = LDAPPacketBuilder.anonymous_bind(msg_id=1)
        raw = self._send_recv(pdu)
        return LDAPResponseParser.parse_bind_response(raw)

    def simple_bind(self, dn: str, password: str, msg_id: int = 1) -> Dict[str, Any]:
        pdu = LDAPPacketBuilder.simple_bind(dn, password, msg_id=msg_id)
        raw = self._send_recv(pdu)
        return LDAPResponseParser.parse_bind_response(raw)

    def rootdse(self) -> Dict[str, Any]:
        pdu = LDAPPacketBuilder.rootdse_search(msg_id=2)
        raw = self._send_recv(pdu, recv_size=16384)
        entries, done = LDAPResponseParser.parse_search_results(raw)
        return {"entries": entries, "done": done}

    def search(
        self, base_dn: str, filter_bytes: bytes, attributes: List[str],
        scope: int = 2, msg_id: int = 4, size_limit: int = 1000,
    ) -> Dict[str, Any]:
        pdu = LDAPPacketBuilder.search_request(
            base_dn, scope, filter_bytes, attributes, msg_id, size_limit=size_limit,
        )
        raw = self._send_recv(pdu, recv_size=65536)
        entries, done = LDAPResponseParser.parse_search_results(raw)
        return {"entries": entries, "done": done}

    def start_tls(self, msg_id: int = 1) -> Dict[str, Any]:
        """Sends StartTLS ExtendedRequest. Returns parsed ExtendedResponse.
        Does NOT wrap the socket in TLS afterward (that's a separate step
        the caller performs via upgrade_to_tls() if result is success)."""
        pdu = LDAPPacketBuilder.extended_request(STARTTLS_OID, msg_id)
        raw = self._send_recv(pdu)
        return LDAPResponseParser.parse_extended_response(raw)

    def upgrade_to_tls(self) -> bool:
        """Wraps the existing plaintext socket in TLS, post-StartTLS success.
        Uses a permissive context (assessment tool, not a trust decision)."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self._sock = ctx.wrap_socket(self._sock, server_hostname=self.host)
            return True
        except Exception:  # noqa: BLE001
            return False


# ---------------------------------------------------------------------------
# Phase 2 probe — LDAP signing enforcement (roadmap P1 item 7)
# ---------------------------------------------------------------------------

def test_signing_requirement(host: str, port: int = 389, timeout: float = 6.0) -> Dict[str, Any]:
    """
    Idea borrowed from `ldap-scanner` (audit Part 5), re-implemented on top
    of the existing raw simple-bind primitive instead of impacket.

    Method: attempt a simple bind over a NON-TLS, unsigned connection using
    syntactically-valid-but-wrong credentials (a bind DN that looks real,
    a password that is not). Classify by result code:

      - RESULT_INVALID_CREDS (49): the server evaluated the credentials,
        meaning it accepted an unsigned simple bind far enough to check a
        password. Signing/sealing is NOT being enforced at the bind layer.
      - RESULT_STRONGER_AUTH_REQUIRED (8) or RESULT_UNWILLING (53) with a
        diagnostic message mentioning "stronger"/"confidentiality"/"sign":
        the server rejected the unsigned bind attempt outright — signing
        IS enforced.
      - Anything else (connection refused, protocol error, unexpected
        code): inconclusive — reported as such rather than guessed at,
        per the "no assumed findings" requirement.
    """
    verdict = {
        "check": "ldap_signing_requirement",
        "host": host, "port": port,
        "outcome": "inconclusive",
        "evidence": {},
        "finding": None,
    }
    client = LDAPClient(host, port, timeout=timeout)
    conn = client.connect()
    if not conn.connected:
        verdict["outcome"] = "connection_failed"
        verdict["evidence"]["error"] = conn.error
        return verdict

    try:
        probe_dn = "cn=agent389-probe,dc=example,dc=invalid"
        probe_pw = "Agent389-Probe-Not-A-Real-Password-93f1"
        resp = client.simple_bind(probe_dn, probe_pw)
        verdict["evidence"] = {
            "result_code": resp.get("result_code"),
            "result_name": resp.get("result_name"),
            "diagnostic_message": resp.get("diagnostic_message", ""),
        }
        rc = resp.get("result_code", -1)
        diag = (resp.get("diagnostic_message") or "").lower()

        if rc == RESULT_INVALID_CREDS:
            verdict["outcome"] = "signing_not_enforced"
            verdict["finding"] = {
                "type": "LDAP_SIGNING_NOT_ENFORCED",
                "severity": "medium",
                "description": (
                    "The LDAP server accepted an unsigned simple bind far "
                    "enough to evaluate credentials (result code 49 / "
                    "invalidCredentials) instead of rejecting the connection "
                    "outright for lacking signing/sealing. This is the "
                    "AD LDAP-signing hardening gap addressed by Microsoft's "
                    "post-2020 LDAP channel-binding/signing advisories: an "
                    "attacker on-path can relay or tamper with unsigned "
                    "LDAP traffic."
                ),
            }
        elif rc == RESULT_STRONGER_AUTH_REQUIRED or (
            rc == RESULT_UNWILLING and any(
                kw in diag for kw in ("stronger", "confidential", "sign", "seal")
            )
        ):
            verdict["outcome"] = "signing_enforced"
        else:
            verdict["outcome"] = "inconclusive"
    finally:
        client.close()

    return verdict


def test_starttls_support(host: str, port: int = 389, timeout: float = 6.0) -> Dict[str, Any]:
    """Roadmap P1 item 8. Reports whether StartTLS is offered and whether
    the subsequent TLS handshake actually succeeds (some servers advertise
    support but misconfigure the cert chain / cipher set)."""
    result = {
        "check": "starttls_support",
        "host": host, "port": port,
        "advertised": False,
        "handshake_succeeded": False,
        "finding": None,
    }
    client = LDAPClient(host, port, timeout=timeout)
    conn = client.connect()
    if not conn.connected:
        result["error"] = conn.error
        return result
    try:
        ext_resp = client.start_tls()
        if ext_resp.get("success"):
            result["advertised"] = True
            result["handshake_succeeded"] = client.upgrade_to_tls()
        if not result["advertised"]:
            result["finding"] = {
                "type": "STARTTLS_NOT_AVAILABLE",
                "severity": "low",
                "description": (
                    "The server did not accept a StartTLS ExtendedRequest. "
                    "If this LDAP service is not otherwise reachable only "
                    "via LDAPS (636), all traffic including bind "
                    "credentials may be transmitted in cleartext."
                ),
            }
    finally:
        client.close()
    return result
