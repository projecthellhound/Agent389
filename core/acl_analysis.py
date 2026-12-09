"""
Agent389 v16 — core/acl_analysis.py
======================================
Read-only parsing of MS-DTYP self-relative SECURITY_DESCRIPTOR blobs
(the raw bytes returned in an nTSecurityDescriptor attribute), and
detection of dangerous ACEs — the audit's highest-value single addition
(Part 5/9, roadmap P1 item 11). This treats the directory as a graph of
principals and permissions, not just search-injectable text fields, which
was the audit's core critique of v15 having zero AD attack-path awareness.

This module is detection-only: it identifies and reports risky
delegations (GenericAll/WriteDacl/WriteOwner grants, RBCD exposure,
DCSync rights) — it never modifies anything, consistent with the
"verified findings only, nothing assumed" requirement.

SID/ACE structure reference: MS-DTYP 2.4.2 (SID), 2.4.4 (ACE), 2.4.5
(ACL), 2.4.6 (SECURITY_DESCRIPTOR). Well-known extended-right GUIDs
(DCSync rights) per MS-ADTS 5.1.32.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from uuid import UUID

from core.models import DirectoryObjectFinding, Severity, now_iso

# Access mask bits we score (subset of MS-DTYP 2.4.3 ACCESS_MASK)
MASK_GENERIC_ALL    = 0x10000000
MASK_GENERIC_WRITE  = 0x40000000
MASK_WRITE_DACL     = 0x00040000
MASK_WRITE_OWNER    = 0x00080000
MASK_CONTROL_ACCESS = 0x00000100  # "extended right" applies — check object_type GUID

# Well-known GUIDs for DCSync-relevant extended rights (MS-ADTS 5.1.32)
GUID_DS_REPLICATION_GET_CHANGES     = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
GUID_DS_REPLICATION_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"

# ACE types we care about (MS-DTYP 2.4.4.1)
ACE_TYPE_ACCESS_ALLOWED       = 0x00
ACE_TYPE_ACCESS_ALLOWED_OBJECT = 0x05

# Default well-known-privileged RIDs — ACEs granting risky rights TO these
# principals are expected/benign; ACEs granting them to anything else are
# the finding.
_PRIVILEGED_RID_SUFFIXES = {"-512", "-519", "-544", "-500"}  # Domain Admins, Enterprise Admins, Administrators, built-in Administrator

# UAC flag bits (subset)
UAC_DONT_REQ_PREAUTH = 0x400000
UAC_ACCOUNTDISABLE   = 0x000002


@dataclass
class ParsedACE:
    ace_type: int
    mask: int
    trustee_sid: str
    object_type: Optional[str] = None


@dataclass
class ParsedSecurityDescriptor:
    owner_sid: Optional[str]
    group_sid: Optional[str]
    dacl_present: bool
    aces: List[ParsedACE]


def _parse_sid(data: bytes) -> str:
    if len(data) < 8:
        return "S-UNKNOWN"
    revision = data[0]
    sub_auth_count = data[1]
    authority = int.from_bytes(data[2:8], "big")
    subs = []
    off = 8
    for _ in range(sub_auth_count):
        if off + 4 > len(data):
            break
        subs.append(int.from_bytes(data[off:off + 4], "little"))
        off += 4
    return "S-" + "-".join(str(x) for x in [revision, authority] + subs)


def _sid_len(data: bytes, offset: int) -> int:
    if offset + 2 > len(data):
        return 0
    sub_auth_count = data[offset + 1]
    return 8 + 4 * sub_auth_count


def binary_attr_to_bytes(value: str) -> bytes:
    """LDAPResponseParser.parse_search_results() decodes SearchResultEntry
    attribute values as UTF-8 text, falling back to a hex string when a
    value isn't valid UTF-8 (which binary attributes like
    nTSecurityDescriptor essentially always are). This reverses that
    fallback so callers that need the raw bytes (ACL analysis) can recover
    them. Falls back to a direct UTF-8 re-encode only if the value isn't
    valid hex at all, which should not happen for genuinely binary
    attributes but is handled defensively rather than raising."""
    try:
        return bytes.fromhex(value)
    except ValueError:
        return value.encode("utf-8", errors="replace")


def parse_security_descriptor(blob: bytes) -> Optional[ParsedSecurityDescriptor]:
    """Parses a self-relative SECURITY_DESCRIPTOR. Returns None on any
    structural inconsistency rather than raising or guessing — a finding
    should never be produced from a descriptor we couldn't confidently
    parse."""
    try:
        if len(blob) < 20:
            return None
        revision = blob[0]
        if revision != 1:
            return None
        control = int.from_bytes(blob[2:4], "little")
        self_relative = bool(control & 0x8000)
        dacl_present = bool(control & 0x0004)
        if not self_relative:
            return None  # absolute-format SDs need a different offset scheme; not expected from LDAP

        off_owner = int.from_bytes(blob[4:8], "little")
        off_group = int.from_bytes(blob[8:12], "little")
        off_dacl  = int.from_bytes(blob[16:20], "little")

        owner_sid = _parse_sid(blob[off_owner:]) if off_owner else None
        group_sid = _parse_sid(blob[off_group:]) if off_group else None

        aces: List[ParsedACE] = []
        if dacl_present and off_dacl:
            acl = blob[off_dacl:]
            if len(acl) < 8:
                return ParsedSecurityDescriptor(owner_sid, group_sid, dacl_present, [])
            ace_count = int.from_bytes(acl[4:6], "little")
            pos = 8
            for _ in range(ace_count):
                if pos + 4 > len(acl):
                    break
                ace_type = acl[pos]
                ace_size = int.from_bytes(acl[pos + 2:pos + 4], "little")
                ace_body = acl[pos + 4:pos + ace_size]
                if ace_type == ACE_TYPE_ACCESS_ALLOWED and len(ace_body) >= 8:
                    mask = int.from_bytes(ace_body[0:4], "little")
                    sid = _parse_sid(ace_body[4:])
                    aces.append(ParsedACE(ace_type, mask, sid))
                elif ace_type == ACE_TYPE_ACCESS_ALLOWED_OBJECT and len(ace_body) >= 12:
                    mask = int.from_bytes(ace_body[0:4], "little")
                    flags = int.from_bytes(ace_body[4:8], "little")
                    p = 8
                    object_type = None
                    if flags & 0x1:  # ACE_OBJECT_TYPE_PRESENT
                        object_type = str(UUID(bytes_le=ace_body[p:p + 16]))
                        p += 16
                    if flags & 0x2:  # ACE_INHERITED_OBJECT_TYPE_PRESENT
                        p += 16
                    sid = _parse_sid(ace_body[p:])
                    aces.append(ParsedACE(ace_type, mask, sid, object_type=object_type))
                pos += ace_size
        return ParsedSecurityDescriptor(owner_sid, group_sid, dacl_present, aces)
    except Exception:
        return None


def _is_privileged_sid(sid: str) -> bool:
    return any(sid.endswith(suf) for suf in _PRIVILEGED_RID_SUFFIXES)


def analyze_object_acl(object_dn: str, sd_blob: bytes) -> List[DirectoryObjectFinding]:
    """Detection-only ACL analysis for one directory object. Returns a
    finding per dangerous ACE granted to a non-privileged trustee."""
    findings: List[DirectoryObjectFinding] = []
    parsed = parse_security_descriptor(sd_blob)
    if parsed is None:
        return findings

    for ace in parsed.aces:
        if _is_privileged_sid(ace.trustee_sid):
            continue  # expected — privileged groups are supposed to have these rights

        if ace.mask & MASK_GENERIC_ALL:
            findings.append(DirectoryObjectFinding(
                finding_id=f"acl-{abs(hash((object_dn, ace.trustee_sid, 'GA')))%10**8}",
                finding_type="ACL_GENERICALL_EXPOSURE",
                object_dn=object_dn, trustee=ace.trustee_sid, severity=Severity.CRITICAL,
                description=(
                    f"Principal {ace.trustee_sid} holds GenericAll (full control) over "
                    f"'{object_dn}'. This grants complete control of the object, including "
                    f"the ability to reset passwords, modify group membership, or take "
                    f"ownership — equivalent to compromising the object directly."
                ),
                evidence={"mask": hex(ace.mask), "object_dn": object_dn},
            ))
        elif ace.mask & MASK_WRITE_DACL:
            findings.append(DirectoryObjectFinding(
                finding_id=f"acl-{abs(hash((object_dn, ace.trustee_sid, 'WD')))%10**8}",
                finding_type="ACL_WRITEDACL_EXPOSURE",
                object_dn=object_dn, trustee=ace.trustee_sid, severity=Severity.HIGH,
                description=(
                    f"Principal {ace.trustee_sid} holds WriteDacl on '{object_dn}', allowing "
                    f"it to grant itself (or anyone) further rights up to and including "
                    f"GenericAll — an indirect but complete privilege-escalation path."
                ),
                evidence={"mask": hex(ace.mask), "object_dn": object_dn},
            ))
        elif ace.mask & MASK_WRITE_OWNER:
            findings.append(DirectoryObjectFinding(
                finding_id=f"acl-{abs(hash((object_dn, ace.trustee_sid, 'WO')))%10**8}",
                finding_type="ACL_WRITEOWNER_EXPOSURE",
                object_dn=object_dn, trustee=ace.trustee_sid, severity=Severity.HIGH,
                description=(
                    f"Principal {ace.trustee_sid} holds WriteOwner on '{object_dn}', allowing "
                    f"it to take ownership and subsequently grant itself further rights."
                ),
                evidence={"mask": hex(ace.mask), "object_dn": object_dn},
            ))

        if ace.mask & MASK_CONTROL_ACCESS and ace.object_type:
            if ace.object_type.lower() in (GUID_DS_REPLICATION_GET_CHANGES, GUID_DS_REPLICATION_GET_CHANGES_ALL):
                findings.append(DirectoryObjectFinding(
                    finding_id=f"acl-{abs(hash((object_dn, ace.trustee_sid, 'DCSYNC')))%10**8}",
                    finding_type="DCSYNC_RIGHTS_EXPOSURE",
                    object_dn=object_dn, trustee=ace.trustee_sid, severity=Severity.CRITICAL,
                    description=(
                        f"Principal {ace.trustee_sid} holds a DS-Replication-Get-Changes* "
                        f"extended right on '{object_dn}', normally reserved for Domain "
                        f"Controllers and Domain/Enterprise Admins. This allows DCSync — "
                        f"requesting replication of any credential material, including "
                        f"the krbtgt account, from the domain."
                    ),
                    evidence={"extended_right_guid": ace.object_type, "object_dn": object_dn},
                ))
    return findings


def analyze_machine_account_quota(quota_value: Optional[str]) -> List[DirectoryObjectFinding]:
    """RBCD-adjacent finding: a non-zero ms-DS-MachineAccountQuota means
    any authenticated (or, if anonymous bind succeeded, ANY) principal can
    join computer accounts to the domain — the prerequisite for the
    machine-account-quota-abuse -> RBCD attack chain."""
    findings: List[DirectoryObjectFinding] = []
    try:
        quota = int(quota_value) if quota_value is not None else None
    except (TypeError, ValueError):
        quota = None
    if quota and quota > 0:
        findings.append(DirectoryObjectFinding(
            finding_id=f"rbcd-quota-{abs(hash(quota_value))%10**8}",
            finding_type="MACHINE_ACCOUNT_QUOTA_NONZERO",
            object_dn="(domain root)", trustee=None, severity=Severity.MEDIUM,
            description=(
                f"ms-DS-MachineAccountQuota is set to {quota} (AD default is 10, not 0). "
                f"Any authenticated principal — and, if anonymous bind succeeds, potentially "
                f"any unauthenticated one — can join up to {quota} computer account(s) to the "
                f"domain, which is the prerequisite for Resource-Based Constrained Delegation "
                f"(RBCD) abuse against any object that principal can also write "
                f"msDS-AllowedToActOnBehalfOfOtherIdentity on."
            ),
            evidence={"quota": quota},
        ))
    return findings


def analyze_kerberoastable_accounts(entries: List[Dict[str, Any]]) -> List[DirectoryObjectFinding]:
    """Flags accounts with a servicePrincipalName set (Kerberoastable) and
    accounts with UAC bit DONT_REQ_PREAUTH set (AS-REP roastable)."""
    findings: List[DirectoryObjectFinding] = []
    for e in entries:
        dn = e.get("dn", "")
        attrs = e.get("attributes", {})
        spns = attrs.get("servicePrincipalName", [])
        uac_raw = attrs.get("userAccountControl", ["0"])
        try:
            uac = int(uac_raw[0]) if uac_raw else 0
        except (ValueError, IndexError):
            uac = 0

        if spns:
            findings.append(DirectoryObjectFinding(
                finding_id=f"kerberoast-{abs(hash(dn))%10**8}",
                finding_type="KERBEROASTABLE_ACCOUNT",
                object_dn=dn, trustee=None, severity=Severity.MEDIUM,
                description=(
                    f"Account '{dn}' has {len(spns)} servicePrincipalName value(s) set "
                    f"({', '.join(spns[:3])}{'...' if len(spns) > 3 else ''}), making it a "
                    f"Kerberoasting target: any authenticated user can request a service "
                    f"ticket for it and attempt to crack the ticket's encrypted portion "
                    f"offline to recover the account's password."
                ),
                evidence={"spns": spns},
            ))
        if uac & UAC_DONT_REQ_PREAUTH and not (uac & UAC_ACCOUNTDISABLE):
            findings.append(DirectoryObjectFinding(
                finding_id=f"asrep-{abs(hash(dn))%10**8}",
                finding_type="ASREP_ROASTABLE_ACCOUNT",
                object_dn=dn, trustee=None, severity=Severity.MEDIUM,
                description=(
                    f"Account '{dn}' has the DONT_REQ_PREAUTH UAC flag set, making it "
                    f"AS-REP-roastable: an attacker can request authentication data for "
                    f"this account with NO credentials at all and attempt to crack the "
                    f"response offline."
                ),
                evidence={"userAccountControl": uac},
            ))
    return findings
