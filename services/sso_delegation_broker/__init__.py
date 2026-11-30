"""Project 1: Enterprise SSO & RFC 8693 Agent Delegation Broker."""

from sso_delegation_broker.broker import DelegationPolicyError, SSODelegationBroker
from sso_delegation_broker.revocation import InMemoryRevocationStore, RedisRevocationStore
from sso_delegation_broker.saml_provider import (
    SAML2VerificationError,
    SAML2XMLDSigIdentityProvider,
    mint_xmldsig_saml2_assertion,
)

__all__ = [
    "DelegationPolicyError",
    "InMemoryRevocationStore",
    "RedisRevocationStore",
    "SAML2VerificationError",
    "SAML2XMLDSigIdentityProvider",
    "SSODelegationBroker",
    "mint_xmldsig_saml2_assertion",
]
