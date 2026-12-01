"""Production W3C XML-DSig SAML 2.0 Service Provider Verifier (`IdentityProviderPort`).

Implements standards-compliant XML Digital Signature (`http://www.w3.org/2000/09/xmldsig#`)
verification with Exclusive XML Canonicalization (`http://www.w3.org/2001/10/xml-exc-c14n#`),
SHA-256 reference digest checking, RSA-SHA256 / ECDSA-SHA256 X.509 signature verification,
XXE-hardened parsing, `InResponseTo` / `Recipient` validation, and single-use `Assertion/@ID`
replay prevention via `ReplayNonceStorePort`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
import uuid
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from lxml import etree

from aegis_core.crypto import SigningKeyPair
from aegis_core.models import ClearanceLevel, HumanPrincipal
from aegis_core.ports import ReplayNonceStorePort
from sso_delegation_broker.dpop_ssf import InMemoryReplayNonceStore

SAML2_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
XMLDSIG_NS = "http://www.w3.org/2000/09/xmldsig#"


class SAML2VerificationError(PermissionError):
    """Raised when a SAML 2.0 XML assertion fails W3C XML-DSig, audience, time, or replay checks."""


def _exc_c14n(element: etree._Element) -> bytes:
    """Compute W3C Exclusive XML Canonicalization (`exc-c14n`) bytes."""
    return bytes(etree.tostring(element, method="c14n", exclusive=True, with_comments=False))


def mint_xmldsig_saml2_assertion(
    *,
    idp_signing_key: SigningKeyPair,
    issuer: str,
    sp_audience: str,
    sp_recipient_acs_url: str,
    principal: HumanPrincipal,
    in_response_to: str | None = None,
    ttl_seconds: int = 300,
    now_epoch: int | None = None,
) -> str:
    """Mint a Base64URL-encoded SAML 2.0 Assertion signed with W3C enveloped `<ds:Signature>`."""
    now = now_epoch if now_epoch is not None else int(time.time())
    exp = now + ttl_seconds
    assertion_id = f"_saml2_{uuid.uuid4().hex}"

    nsmap = {"saml": SAML2_NS, "ds": XMLDSIG_NS}
    root = etree.Element(
        f"{{{SAML2_NS}}}Assertion",
        nsmap=nsmap,
        ID=assertion_id,
        Version="2.0",
        IssueInstant=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
    )
    issuer_el = etree.SubElement(root, f"{{{SAML2_NS}}}Issuer")
    issuer_el.text = issuer

    subj_el = etree.SubElement(root, f"{{{SAML2_NS}}}Subject")
    name_id = etree.SubElement(subj_el, f"{{{SAML2_NS}}}NameID")
    name_id.text = principal.subject_id
    sc_el = etree.SubElement(
        subj_el,
        f"{{{SAML2_NS}}}SubjectConfirmation",
        Method="urn:oasis:names:tc:SAML:2.0:cm:bearer",
    )
    scd_attrs: dict[str, str] = {
        "Recipient": sp_recipient_acs_url,
        "NotOnOrAfter": str(exp),
    }
    if in_response_to:
        scd_attrs["InResponseTo"] = in_response_to
    etree.SubElement(sc_el, f"{{{SAML2_NS}}}SubjectConfirmationData", **scd_attrs)

    cond_el = etree.SubElement(
        root,
        f"{{{SAML2_NS}}}Conditions",
        NotBefore=str(now),
        NotOnOrAfter=str(exp),
    )
    aud_rest = etree.SubElement(cond_el, f"{{{SAML2_NS}}}AudienceRestriction")
    aud_el = etree.SubElement(aud_rest, f"{{{SAML2_NS}}}Audience")
    aud_el.text = sp_audience

    attrs_el = etree.SubElement(root, f"{{{SAML2_NS}}}AttributeStatement")
    attributes = {
        "tenant_id": principal.tenant_id,
        "email": principal.email,
        "display_name": principal.display_name,
        "department": principal.department,
        "groups": ",".join(principal.groups),
        "scopes": " ".join(principal.scopes),
        "clearance": str(int(principal.clearance)),
        "po_approval_limit_usd": str(principal.po_approval_limit_usd),
        "session_id": principal.upstream_session_id,
    }
    for k, v in attributes.items():
        at = etree.SubElement(attrs_el, f"{{{SAML2_NS}}}Attribute", Name=k)
        av = etree.SubElement(at, f"{{{SAML2_NS}}}AttributeValue")
        av.text = v

    # Enveloped transform: digest canonical Assertion BEFORE inserting `<ds:Signature>`
    assertion_digest_b64 = base64.b64encode(hashlib.sha256(_exc_c14n(root)).digest()).decode("ascii")

    sig_alg_uri = (
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
        if idp_signing_key.algorithm == "ES256"
        else "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    )
    sig_el = etree.Element(f"{{{XMLDSIG_NS}}}Signature")
    signed_info = etree.SubElement(sig_el, f"{{{XMLDSIG_NS}}}SignedInfo")
    etree.SubElement(
        signed_info,
        f"{{{XMLDSIG_NS}}}CanonicalizationMethod",
        Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
    )
    etree.SubElement(signed_info, f"{{{XMLDSIG_NS}}}SignatureMethod", Algorithm=sig_alg_uri)
    ref_el = etree.SubElement(signed_info, f"{{{XMLDSIG_NS}}}Reference", URI=f"#{assertion_id}")
    transforms_el = etree.SubElement(ref_el, f"{{{XMLDSIG_NS}}}Transforms")
    etree.SubElement(
        transforms_el,
        f"{{{XMLDSIG_NS}}}Transform",
        Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature",
    )
    etree.SubElement(
        transforms_el,
        f"{{{XMLDSIG_NS}}}Transform",
        Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
    )
    etree.SubElement(
        ref_el,
        f"{{{XMLDSIG_NS}}}DigestMethod",
        Algorithm="http://www.w3.org/2001/04/xmlenc#sha256",
    )
    dv = etree.SubElement(ref_el, f"{{{XMLDSIG_NS}}}DigestValue")
    dv.text = assertion_digest_b64

    # Attach `<ds:Signature>` into tree so namespace inheritance matches verification DOM
    root.insert(1, sig_el)
    signed_info_c14n = _exc_c14n(signed_info)

    priv_key = serialization.load_pem_private_key(idp_signing_key.private_pem, password=None)
    if isinstance(priv_key, ec.EllipticCurvePrivateKey):
        raw_sig = priv_key.sign(signed_info_c14n, ec.ECDSA(hashes.SHA256()))
    elif isinstance(priv_key, rsa.RSAPrivateKey):
        raw_sig = priv_key.sign(signed_info_c14n, padding.PKCS1v15(), hashes.SHA256())
    else:  # pragma: no cover
        raise TypeError("Unsupported SAML signing key type")

    sv = etree.SubElement(sig_el, f"{{{XMLDSIG_NS}}}SignatureValue")
    sv.text = base64.b64encode(raw_sig).decode("ascii")

    xml_bytes = etree.tostring(root, encoding="utf-8", xml_declaration=True)
    return base64.urlsafe_b64encode(xml_bytes).decode("ascii")


class SAML2XMLDSigIdentityProvider:
    """Standards-compliant W3C XML-DSig SAML 2.0 Service Provider (`IdentityProviderPort`)."""

    def __init__(
        self,
        *,
        expected_issuer: str,
        sp_audience: str,
        sp_recipient_acs_url: str,
        idp_public_key_pem: bytes,
        nonce_store: ReplayNonceStorePort | None = None,
        clock_skew_seconds: int = 30,
    ) -> None:
        self._issuer = expected_issuer
        self._audience = sp_audience
        self._acs_url = sp_recipient_acs_url
        self._pub_key: Any = serialization.load_pem_public_key(idp_public_key_pem)
        self._nonce_store = nonce_store or InMemoryReplayNonceStore()
        self._skew = clock_skew_seconds

    def verify_subject_token(
        self,
        subject_token: str,
        token_type: Literal[
            "urn:ietf:params:oauth:token-type:access_token",
            "urn:ietf:params:oauth:token-type:id_token",
            "urn:ietf:params:oauth:token-type:saml2",
        ],
        *,
        expected_in_response_to: str | None = None,
        now_epoch: int | None = None,
    ) -> HumanPrincipal:
        if token_type != "urn:ietf:params:oauth:token-type:saml2":  # noqa: S105
            raise SAML2VerificationError("SAML2XMLDSigIdentityProvider requires saml2 token_type")

        try:
            padded = subject_token + "=" * (-len(subject_token) % 4)
            xml_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
            parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
            root = etree.fromstring(xml_bytes, parser=parser)
        except Exception as exc:
            raise SAML2VerificationError(f"Malformed SAML 2.0 XML payload: {exc}") from exc

        ns = {"s": SAML2_NS, "ds": XMLDSIG_NS}
        if root.tag != f"{{{SAML2_NS}}}Assertion":
            raise SAML2VerificationError("Root element must be saml:Assertion")

        assertion_id = str(root.get("ID", ""))
        if not assertion_id:
            raise SAML2VerificationError("SAML Assertion missing mandatory ID attribute")

        sig_el = root.find("ds:Signature", namespaces=ns)
        if sig_el is None:
            raise SAML2VerificationError("Missing W3C ds:Signature element")
        signed_info = sig_el.find("ds:SignedInfo", namespaces=ns)
        sig_val_text = sig_el.findtext("ds:SignatureValue", default="", namespaces=ns).strip()
        ref_el = (
            signed_info.find("ds:Reference", namespaces=ns) if signed_info is not None else None
        )
        if signed_info is None or ref_el is None or not sig_val_text:
            raise SAML2VerificationError("Incomplete ds:SignedInfo or ds:SignatureValue")

        ref_uri = str(ref_el.get("URI", ""))
        if ref_uri != f"#{assertion_id}":
            raise SAML2VerificationError(
                f"XML Signature Wrapping (XSW) blocked: Reference URI {ref_uri!r} != #{assertion_id}"
            )

        # 1. Verify cryptographic signature over Exclusive-C14N `<ds:SignedInfo>` BEFORE mutating tree
        try:
            signed_info_c14n = _exc_c14n(signed_info)
        except etree.LxmlError as exc:
            raise SAML2VerificationError(f"SAML SignedInfo canonicalization failed: {exc}") from exc
        try:
            sig_bytes = base64.b64decode(sig_val_text)
            if isinstance(self._pub_key, ec.EllipticCurvePublicKey):
                self._pub_key.verify(sig_bytes, signed_info_c14n, ec.ECDSA(hashes.SHA256()))
            elif isinstance(self._pub_key, rsa.RSAPublicKey):
                self._pub_key.verify(
                    sig_bytes, signed_info_c14n, padding.PKCS1v15(), hashes.SHA256()
                )
            else:  # pragma: no cover
                raise SAML2VerificationError("Unsupported IdP public key algorithm")
        except (InvalidSignature, ValueError) as exc:
            raise SAML2VerificationError("W3C XML-DSig cryptographic signature invalid") from exc

        # 2. Enveloped-signature transform: remove `<ds:Signature>` and verify SHA-256 DigestValue
        expected_digest = ref_el.findtext("ds:DigestValue", default="", namespaces=ns).strip()
        root.remove(sig_el)
        try:
            root_c14n = _exc_c14n(root)
        except etree.LxmlError as exc:
            raise SAML2VerificationError(f"SAML Assertion canonicalization failed: {exc}") from exc
        actual_digest = base64.b64encode(hashlib.sha256(root_c14n).digest()).decode("ascii")
        if not hmac.compare_digest(expected_digest, actual_digest):
            raise SAML2VerificationError("W3C XML-DSig Reference DigestValue mismatch (tampered XML)")
        if any(not isinstance(node.tag, str) for node in root.iter()):
            raise SAML2VerificationError(
                "XML comments or processing instructions forbidden in SAML Assertion (CVE-2017-11427)"
            )

        # 3. Validate Issuer, Audience, SubjectConfirmationData, Conditions, and Anti-Replay
        issuer_text = root.findtext("s:Issuer", default="", namespaces=ns).strip()
        if issuer_text != self._issuer:
            raise SAML2VerificationError(f"Untrusted SAML Issuer: {issuer_text!r}")

        aud_text = root.findtext(
            "s:Conditions/s:AudienceRestriction/s:Audience", default="", namespaces=ns
        ).strip()
        if aud_text != self._audience:
            raise SAML2VerificationError(f"SAML Audience mismatch: {aud_text!r}")

        scd = root.find("s:Subject/s:SubjectConfirmation/s:SubjectConfirmationData", namespaces=ns)
        if scd is None or str(scd.get("Recipient", "")) != self._acs_url:
            raise SAML2VerificationError("SAML SubjectConfirmationData Recipient mismatch")
        if expected_in_response_to is not None and str(scd.get("InResponseTo", "")) != expected_in_response_to:
            raise SAML2VerificationError("SAML InResponseTo correlation mismatch")

        cond = root.find("s:Conditions", namespaces=ns)
        if cond is None:
            raise SAML2VerificationError("Missing SAML Conditions")
        not_before = int(cond.get("NotBefore", "0"))
        not_on_or_after = int(cond.get("NotOnOrAfter", "0"))
        now = now_epoch if now_epoch is not None else int(time.time())
        if now < not_before - self._skew or now >= not_on_or_after:
            raise SAML2VerificationError("SAML 2.0 Assertion expired or not yet valid")

        ttl = max(60, not_on_or_after - now)
        if not self._nonce_store.check_and_mark_seen(f"saml2:{assertion_id}", ttl):
            raise SAML2VerificationError(f"Replayed SAML 2.0 Assertion ID blocked: {assertion_id}")

        subject_id = root.findtext("s:Subject/s:NameID", default="", namespaces=ns).strip()
        attrs: dict[str, str] = {}
        for attr_el in root.findall("s:AttributeStatement/s:Attribute", namespaces=ns):
            attrs[str(attr_el.get("Name", ""))] = attr_el.findtext(
                "s:AttributeValue", default="", namespaces=ns
            )

        groups = tuple(g for g in attrs.get("groups", "").split(",") if g)
        scopes = tuple(s for s in attrs.get("scopes", "").split(" ") if s)
        return HumanPrincipal(
            tenant_id=attrs.get("tenant_id", "default"),
            subject_id=subject_id,
            email=attrs.get("email", f"{subject_id}@enterprise.local"),
            display_name=attrs.get("display_name", subject_id),
            department=attrs.get("department", "GENERAL"),
            groups=groups,
            scopes=scopes,
            clearance=ClearanceLevel(int(attrs.get("clearance", "10"))),
            po_approval_limit_usd=int(attrs.get("po_approval_limit_usd", "0")),
            auth_method="saml2",
            upstream_session_id=attrs.get("session_id", assertion_id),
        )
