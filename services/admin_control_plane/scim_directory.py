"""RFC 7644 SCIM 2.0 `/Users` & `/Groups` Provisioning Engine with ReBAC & Revocation Cascade.

Completes Stage 1 SCIM lifecycle (`POST`, `GET` filter/pagination, `PATCH` `PatchOp` active/group
mutations, and `DELETE` deprovisioning) with immediate session/token revocation and write-through
into PostgreSQL `rebac_tuples` & `rebac_group_hierarchy`.
"""

from __future__ import annotations

import hashlib
import re
import threading
import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from aegis_core.models import ReBACGroupHierarchyEdge
from aegis_core.ports import ReBACDirectoryStorePort, RevocationStorePort

SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
SCIM_PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
SCIM_LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"

_EQ_FILTER_RE = re.compile(r'^\s*([A-Za-z0-9_.]+)\s+eq\s+"([^"]*)"\s*$', re.IGNORECASE)


class SCIMUserResource(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schemas: list[str] = Field(default_factory=lambda: [SCIM_USER_SCHEMA])
    id: str
    externalId: str | None = None  # noqa: N815 - RFC 7643 exact attribute casing
    userName: str  # noqa: N815
    displayName: str = ""  # noqa: N815
    active: bool = True
    department: str = "GENERAL"
    groups: list[str] = Field(default_factory=list)
    meta: dict[str, str] = Field(default_factory=dict)


class SCIMDirectoryManager:
    """Thread-safe RFC 7644 SCIM 2.0 User/Group registry with ReBAC & Revocation write-through."""

    def __init__(
        self,
        *,
        directory_store: ReBACDirectoryStorePort | None = None,
        revocation_store: RevocationStorePort | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._users_by_tenant: dict[str, dict[str, SCIMUserResource]] = {}
        self._store = directory_store
        self._revocation = revocation_store

    @staticmethod
    def _compute_etag(user_name: str, active: bool, groups: list[str], version: int) -> str:
        digest = hashlib.sha256(
            f"{user_name}|{active}|{','.join(sorted(groups))}|{version}".encode()
        ).hexdigest()[:12]
        return f'W/"{digest}"'

    def create_user(self, *, tenant_id: str, payload: dict[str, Any]) -> SCIMUserResource:
        schemas = payload.get("schemas", [SCIM_USER_SCHEMA])
        if SCIM_USER_SCHEMA not in schemas:
            raise ValueError(f"Invalid SCIM User schema; expected {SCIM_USER_SCHEMA}")
        user_name = str(payload.get("userName", "")).strip()
        if not user_name:
            raise ValueError("SCIM User requires non-empty userName")

        raw_groups = payload.get("groups", [])
        groups = [
            str(g["value"] if isinstance(g, dict) else g).strip()
            for g in raw_groups
            if (g.get("value") if isinstance(g, dict) else g)
        ]
        active = bool(payload.get("active", True))
        uid = str(payload.get("id") or f"scim-u-{uuid.uuid4().hex[:12]}")
        etag = self._compute_etag(user_name, active, groups, 1)

        rec = SCIMUserResource(
            id=uid,
            externalId=str(payload["externalId"]) if payload.get("externalId") else None,
            userName=user_name,
            displayName=str(payload.get("displayName", user_name)),
            active=active,
            department=str(payload.get("department", "GENERAL")),
            groups=groups,
            meta={"resourceType": "User", "version": etag},
        )
        with self._lock:
            tenant_map = self._users_by_tenant.setdefault(tenant_id, {})
            if any(u.userName.lower() == user_name.lower() for u in tenant_map.values()):
                raise ValueError(f"SCIM userName {user_name!r} already exists in tenant {tenant_id!r}")
            tenant_map[uid] = rec

        if active and groups and self._store is not None:
            edges = [
                ReBACGroupHierarchyEdge(
                    tenant_id=tenant_id,
                    parent_group=grp,
                    child_type="user",
                    child_id=user_name,
                )
                for grp in groups
            ]
            self._store.upsert_rebac_hierarchy_and_tuples(edges=edges, tuples=[])
        return rec

    def list_users(
        self,
        *,
        tenant_id: str,
        scim_filter: str | None = None,
        start_index: int = 1,
        count: int = 50,
    ) -> dict[str, Any]:
        with self._lock:
            items = list(self._users_by_tenant.get(tenant_id, {}).values())

        if scim_filter:
            m = _EQ_FILTER_RE.match(scim_filter)
            if not m:
                raise ValueError(f"Unsupported SCIM filter syntax: {scim_filter!r}")
            attr, target = m.group(1).lower(), m.group(2)
            if attr == "username":
                items = [u for u in items if u.userName.lower() == target.lower()]
            elif attr == "externalid":
                items = [u for u in items if (u.externalId or "") == target]
            elif attr == "active":
                want = target.lower() == "true"
                items = [u for u in items if u.active is want]
            else:
                raise ValueError(f"Unsupported SCIM filter attribute: {attr!r}")

        zero_idx = max(0, start_index - 1)
        page = items[zero_idx : zero_idx + max(1, count)]
        return {
            "schemas": [SCIM_LIST_SCHEMA],
            "totalResults": len(items),
            "startIndex": start_index,
            "itemsPerPage": len(page),
            "Resources": [u.model_dump() for u in page],
        }

    def patch_user(
        self,
        *,
        tenant_id: str,
        user_id: str,
        patch_payload: dict[str, Any],
    ) -> SCIMUserResource:
        schemas = patch_payload.get("schemas", [])
        if SCIM_PATCH_SCHEMA not in schemas:
            raise ValueError(f"SCIM PATCH requires schema {SCIM_PATCH_SCHEMA}")

        with self._lock:
            tenant_map = self._users_by_tenant.get(tenant_id, {})
            curr = tenant_map.get(user_id)
            if curr is None:
                raise KeyError(f"Unknown SCIM user_id: {user_id!r}")

            active = curr.active
            display_name = curr.displayName
            groups = list(curr.groups)

            for op_obj in patch_payload.get("Operations", []):
                op = str(op_obj.get("op", "replace")).lower()
                path = str(op_obj.get("path", "")).lower()
                val = op_obj.get("value")

                if op == "replace":
                    if path == "active":
                        active = bool(val)
                    elif path == "displayname":
                        display_name = str(val)
                    elif path == "" and isinstance(val, dict):
                        if "active" in val:
                            active = bool(val["active"])
                        if "displayName" in val:
                            display_name = str(val["displayName"])
                elif op == "add" and path == "groups" and isinstance(val, list):
                    for item in val:
                        g = str(item["value"] if isinstance(item, dict) else item)
                        if g not in groups:
                            groups.append(g)
                elif op == "remove" and path.startswith("groups"):
                    if isinstance(val, list):
                        rem = {str(item["value"] if isinstance(item, dict) else item) for item in val}
                        groups = [g for g in groups if g not in rem]
                    else:
                        groups = []

            updated = curr.model_copy(
                update={
                    "active": active,
                    "displayName": display_name,
                    "groups": groups,
                    "meta": {
                        "resourceType": "User",
                        "version": self._compute_etag(curr.userName, active, groups, 2),
                    },
                }
            )
            tenant_map[user_id] = updated

        if not active:
            if self._revocation is not None:
                self._revocation.revoke_all_for_subject(curr.userName, "scim_user_deactivated")
            if self._store is not None:
                self._store.remove_subject_grants(tenant_id=tenant_id, subject_id=curr.userName)
        elif self._store is not None:
            self._store.remove_subject_grants(tenant_id=tenant_id, subject_id=curr.userName)
            if groups:
                self._store.upsert_rebac_hierarchy_and_tuples(
                    edges=[
                        ReBACGroupHierarchyEdge(
                            tenant_id=tenant_id,
                            parent_group=g,
                            child_type="user",
                            child_id=curr.userName,
                        )
                        for g in groups
                    ],
                    tuples=[],
                )
        return updated

    def delete_user(self, *, tenant_id: str, user_id: str) -> dict[str, Any]:
        with self._lock:
            tenant_map = self._users_by_tenant.get(tenant_id, {})
            removed = tenant_map.pop(user_id, None)
        if removed is None:
            raise KeyError(f"Unknown SCIM user_id: {user_id!r}")

        revoked = 0
        if self._revocation is not None:
            revoked = self._revocation.revoke_all_for_subject(
                removed.userName, "scim_user_deleted"
            )
        if self._store is not None:
            self._store.remove_subject_grants(tenant_id=tenant_id, subject_id=removed.userName)
        return {"deleted_user": removed.userName, "revoked_tokens": revoked}
