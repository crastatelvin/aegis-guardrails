"""Minimal SCIM 2.0 provisioning endpoints for admin users."""

from __future__ import annotations

import hmac
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import get_settings
from ...db import AdminAudit, AdminSession, AdminUser, get_session

router = APIRouter(prefix="/scim/v2", tags=["scim"])
TENANT_ID = "ten_default"
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"


class ScimError(Exception):
    def __init__(self, status: int, detail: str, scim_type: str | None = None) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.scim_type = scim_type


def scim_error_response(exc: ScimError) -> JSONResponse:
    body: dict[str, Any] = {"schemas": [ERROR_SCHEMA], "detail": exc.detail, "status": str(exc.status)}
    if exc.scim_type:
        body["scimType"] = exc.scim_type
    return JSONResponse(status_code=exc.status, content=body)


def verify_scim(request: Request) -> None:
    configured = get_settings().scim_token
    if not configured:
        raise ScimError(403, "SCIM provisioning is not configured")
    header = request.headers.get("authorization") or ""
    token = header[7:].strip() if header.lower().startswith("bearer ") else ""
    if not token or not hmac.compare_digest(token, configured):
        raise ScimError(401, "Invalid SCIM bearer token")


def _user_resource(user: AdminUser) -> dict[str, Any]:
    given, _, family = user.display_name.partition(" ")
    return {
        "schemas": [USER_SCHEMA],
        "id": user.id,
        "externalId": user.external_id,
        "userName": user.username,
        "name": {"givenName": given, "familyName": family},
        "displayName": user.display_name,
        "emails": [{"value": user.username, "primary": True}],
        "active": user.active,
        "roles": [{"value": role} for role in (user.roles or [])],
        "meta": {
            "resourceType": "User",
            "created": user.created_at.isoformat() if user.created_at else None,
            "lastModified": user.updated_at.isoformat() if user.updated_at else None,
            "location": f"/scim/v2/Users/{user.id}",
        },
    }


def _string_val(value: Any) -> str:
    return str(value).strip().lower() if value is not None else ""


@router.get("/ServiceProviderConfig")
async def service_provider_config(request: Request) -> dict:
    verify_scim(request)
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": 200},
        "changePassword": {"supported": False},
        "sort": {"supported": False},
        "etag": {"supported": False},
        "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer token", "primary": True}],
    }


@router.get("/Schemas")
async def schemas(request: Request) -> dict:
    verify_scim(request)
    return {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": 1,
        "Resources": [
            {
                "id": USER_SCHEMA,
                "name": "User",
                "attributes": [
                    {"name": "userName", "type": "string", "required": True, "uniqueness": "server"},
                    {"name": "active", "type": "boolean"},
                    {"name": "displayName", "type": "string"},
                    {"name": "externalId", "type": "string"},
                ],
            }
        ],
    }


@router.get("/Users")
async def list_users(
    request: Request,
    filter: str | None = None,
    startIndex: int = 1,
    count: int = 100,
    session: AsyncSession = Depends(get_session),
) -> dict:
    verify_scim(request)
    query = select(AdminUser).where(AdminUser.tenant_id == TENANT_ID).order_by(AdminUser.created_at.asc())
    rows = list((await session.execute(query)).scalars().all())
    if filter:
        lowered = filter.lower()
        if "username eq" in lowered:
            wanted = _string_val(filter.split("eq", 1)[1].strip().strip('"'))
            rows = [u for u in rows if u.username.lower() == wanted]
        elif "externalid eq" in lowered:
            wanted = filter.split("eq", 1)[1].strip().strip('"')
            rows = [u for u in rows if (u.external_id or "") == wanted]
    total = len(rows)
    start = max(1, startIndex)
    page = rows[start - 1 : start - 1 + max(0, min(count, 200))]
    return {
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": len(page),
        "Resources": [_user_resource(user) for user in page],
    }


@router.post("/Users", status_code=201)
async def create_user(request: Request, body: dict[str, Any], session: AsyncSession = Depends(get_session)):
    verify_scim(request)
    username = str(body.get("userName") or "").strip().lower()
    if not username:
        raise ScimError(400, "userName is required", "invalidValue")
    existing = (
        await session.execute(
            select(AdminUser).where(AdminUser.tenant_id == TENANT_ID, AdminUser.username == username)
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise ScimError(409, "A user with this userName already exists", "uniqueness")
    name = body.get("name") or {}
    display_name = str(body.get("displayName") or "").strip() or f"{name.get('givenName', '')} {name.get('familyName', '')}".strip() or username
    roles = [str(role.get("value") if isinstance(role, dict) else role) for role in (body.get("roles") or ["admin"])]
    user = AdminUser(
        tenant_id=TENANT_ID,
        username=username,
        display_name=display_name,
        external_id=body.get("externalId"),
        roles=roles or ["admin"],
        active=bool(body.get("active", True)),
    )
    session.add(user)
    await session.flush()
    session.add(
        AdminAudit(
            tenant_id=TENANT_ID,
            actor="scim",
            action="scim.user.create",
            target=user.id,
            detail={"userName": username},
        )
    )
    await session.commit()
    await session.refresh(user)
    return JSONResponse(status_code=201, content=_user_resource(user))


async def _get_user(session: AsyncSession, user_id: str) -> AdminUser:
    user = await session.get(AdminUser, user_id)
    if user is None or user.tenant_id != TENANT_ID:
        raise ScimError(404, "User not found")
    return user


async def _revoke_sessions(session: AsyncSession, user_id: str) -> None:
    rows = (
        await session.execute(
            select(AdminSession).where(AdminSession.user_id == user_id, AdminSession.revoked_at.is_(None))
        )
    ).scalars().all()
    for row in rows:
        row.revoked_at = datetime.now(UTC)


@router.get("/Users/{user_id}")
async def get_user(user_id: str, request: Request, session: AsyncSession = Depends(get_session)):
    verify_scim(request)
    return _user_resource(await _get_user(session, user_id))


def _apply_scim_patch(user: AdminUser, operations: list[dict[str, Any]]) -> None:
    for operation in operations:
        if not isinstance(operation, dict):
            continue
        op = str(operation.get("op", "")).lower()
        path = str(operation.get("path", "")).strip()
        value = operation.get("value")
        if op == "remove":
            if path == "externalId":
                user.external_id = None
            elif path in {"displayName", "name.givenName", "name.familyName"}:
                user.display_name = ""
            else:
                raise ScimError(400, f"Unsupported remove path: {path}", "invalidPath")
            continue
        if path in {"active", ""} and isinstance(value, bool) and path == "active":
            user.active = value
            continue
        if path == "active":
            user.active = bool(value)
        elif path == "displayName":
            user.display_name = str(value)
        elif path == "userName":
            user.username = str(value).strip().lower()
        elif path == "externalId":
            user.external_id = str(value) if value is not None else None
        elif path in {"name.givenName", "name.familyName"}:
            given, _, family = user.display_name.partition(" ")
            if path.endswith("givenName"):
                user.display_name = f"{value} {family}".strip()
            else:
                user.display_name = f"{given} {value}".strip()
        elif path == "roles":
            values = [str(v.get("value") if isinstance(v, dict) else v) for v in (value or [])]
            user.roles = values or ["admin"]
        elif path == "" and isinstance(value, dict):
            if "active" in value:
                user.active = bool(value["active"])
            if "displayName" in value:
                user.display_name = str(value["displayName"])
            if "userName" in value:
                user.username = str(value["userName"]).strip().lower()
            if "externalId" in value:
                user.external_id = value["externalId"]
        else:
            raise ScimError(400, f"Unsupported patch path: {path}", "invalidPath")


@router.patch("/Users/{user_id}")
async def patch_user(
    user_id: str,
    request: Request,
    body: dict[str, Any],
    session: AsyncSession = Depends(get_session),
):
    verify_scim(request)
    user = await _get_user(session, user_id)
    operations = body.get("Operations") or body.get("operations") or []
    if not isinstance(operations, list):
        raise ScimError(400, "Operations must be a list", "invalidSyntax")
    _apply_scim_patch(user, operations)
    if not user.active:
        await _revoke_sessions(session, user.id)
    session.add(
        AdminAudit(
            tenant_id=TENANT_ID,
            actor="scim",
            action="scim.user.patch",
            target=user.id,
            detail={"operations": operations, "active": user.active},
        )
    )
    await session.commit()
    await session.refresh(user)
    return _user_resource(user)


@router.put("/Users/{user_id}")
async def put_user(
    user_id: str,
    request: Request,
    body: dict[str, Any],
    session: AsyncSession = Depends(get_session),
):
    verify_scim(request)
    user = await _get_user(session, user_id)
    username = str(body.get("userName") or user.username).strip().lower()
    duplicate = (
        await session.execute(
            select(AdminUser).where(
                AdminUser.tenant_id == TENANT_ID,
                AdminUser.username == username,
                AdminUser.id != user.id,
            )
        )
    ).scalar_one_or_none()
    if duplicate is not None:
        raise ScimError(409, "A user with this userName already exists", "uniqueness")
    name = body.get("name") or {}
    user.username = username
    user.display_name = str(body.get("displayName") or f"{name.get('givenName', '')} {name.get('familyName', '')}".strip() or username)
    user.external_id = body.get("externalId")
    user.active = bool(body.get("active", user.active))
    if "roles" in body:
        user.roles = [str(r.get("value") if isinstance(r, dict) else r) for r in (body.get("roles") or ["admin"])]
    if not user.active:
        await _revoke_sessions(session, user.id)
    session.add(
        AdminAudit(tenant_id=TENANT_ID, actor="scim", action="scim.user.replace", target=user.id, detail={"active": user.active})
    )
    await session.commit()
    await session.refresh(user)
    return _user_resource(user)


@router.delete("/Users/{user_id}", status_code=204)
async def delete_user(user_id: str, request: Request, session: AsyncSession = Depends(get_session)):
    verify_scim(request)
    user = await _get_user(session, user_id)
    user.active = False
    await _revoke_sessions(session, user.id)
    session.add(AdminAudit(tenant_id=TENANT_ID, actor="scim", action="scim.user.delete", target=user.id, detail={}))
    await session.commit()
    return Response(status_code=204)
