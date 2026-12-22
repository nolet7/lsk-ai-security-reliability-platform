"""Generate the *development* Keycloak realm.

Secrets are ``${ENV}`` placeholders that Keycloak substitutes at import, so the
file is safe to commit. Staging and production realms are managed separately:
they must not contain these users or the password-grant test client.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

TARGET = Path(__file__).resolve().parent.parent / "deploy/keycloak/lsk-realm.json"

ROLES = [
    "analyst",
    "clinician",
    "support_agent",
    "data_steward",
    "approver",
    "sre",
    "auditor",
    "platform_admin",
    "release_manager",
    "human_reviewer",
    "evaluator",
    "ops_agent",
    "platform_service",
    "approval_broker",
    "model_promoter",
    "route_operator",
    "viewer",
]

# username: (tenant, roles)
USERS = {
    "alice": ("acme-health", ["analyst", "data_steward"]),
    "carol": ("acme-health", ["clinician"]),
    "dana": ("acme-health", ["approver", "auditor"]),
    "bob": ("globex-bank", ["analyst"]),
    "gina": ("globex-bank", ["approver", "auditor"]),
    "sam": ("platform", ["sre"]),
    "priya": ("platform", ["platform_admin"]),
    "grace": ("platform", ["auditor", "human_reviewer"]),
    "rita": ("platform", ["release_manager"]),
}

# client id: (tenant, roles). Applications first, then platform services.
SERVICES = {
    "claims-assistant": ("acme-health", ["analyst"]),
    "support-agent": ("acme-health", ["support_agent"]),
    "legacy-chatbot": ("acme-health", ["analyst"]),
    "shadow-app": ("acme-health", ["analyst"]),
    "evaluation-service": ("eval-lab", ["evaluator"]),
    "incident-investigator": ("platform", ["ops_agent", "platform_service"]),
    "svc-gateway": ("platform", ["platform_service"]),
    "svc-mcp-gateway": ("platform", ["platform_service", "approval_broker"]),
    "svc-approval": ("platform", ["platform_service"]),
    "svc-audit": ("platform", ["platform_service"]),
    "svc-evaluation": ("platform", ["platform_service", "model_promoter", "evaluator"]),
    "svc-incidents": ("platform", ["platform_service"]),
    "svc-synthetic": ("platform", ["platform_service", "route_operator"]),
}


def env_name(client: str) -> str:
    return "KC_SECRET_" + client.upper().replace("-", "_")


def mappers() -> list[dict[str, Any]]:
    def mapper(name: str, kind: str, **config: str) -> dict[str, Any]:
        return {"name": name, "protocol": "openid-connect", "protocolMapper": kind, "config": config}

    access = {"access.token.claim": "true", "id.token.claim": "false", "userinfo.token.claim": "false"}
    return [
        mapper("audience", "oidc-audience-mapper", **{"included.custom.audience": "lsk-platform", **access}),
        mapper(
            "tenant",
            "oidc-usermodel-attribute-mapper",
            **{"user.attribute": "tenant_id", "claim.name": "tenant_id", "jsonType.label": "String", **access},
        ),
        mapper(
            "roles",
            "oidc-usermodel-realm-role-mapper",
            **{"claim.name": "roles", "multivalued": "true", "jsonType.label": "String", **access},
        ),
    ]


def realm() -> dict[str, Any]:
    def client(name: str, **extra: Any) -> dict[str, Any]:
        return {
            "clientId": name,
            "protocol": "openid-connect",
            "protocolMappers": mappers(),
            "standardFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            "defaultClientScopes": ["basic", "profile"],
            "optionalClientScopes": [],
            **extra,
        }

    clients = [
        client(name, secret=f"${{{env_name(name)}}}", serviceAccountsEnabled=True, publicClient=False)
        for name in SERVICES
    ]
    clients.append(
        client(
            "lsk-portal",
            publicClient=True,
            standardFlowEnabled=True,
            redirectUris=["http://localhost:8080/*", "http://127.0.0.1:8080/*"],
            webOrigins=["+"],
            attributes={"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": "+"},
        )
    )
    # Password grant exists only here, for scripted tests against the development realm.
    clients.append(client("lsk-cli", secret="${KC_SECRET_LSK_CLI}", publicClient=False, directAccessGrantsEnabled=True))
    for name in ("claims-assistant",):
        next(c for c in clients if c["clientId"] == name)["directAccessGrantsEnabled"] = True

    users: list[dict[str, Any]] = [
        {
            "username": name,
            "enabled": True,
            "emailVerified": True,
            "email": f"{name}@example.com",
            "firstName": name.title(),
            "lastName": "Synthetic",
            "attributes": {"tenant_id": [tenant]},
            "realmRoles": roles,
            "credentials": [{"type": "password", "value": "${KC_DEMO_USER_PASSWORD}", "temporary": False}],
        }
        for name, (tenant, roles) in USERS.items()
    ]
    users += [
        {
            "username": f"service-account-{name}",
            "enabled": True,
            "serviceAccountClientId": name,
            "attributes": {"tenant_id": [tenant]},
            "realmRoles": roles,
        }
        for name, (tenant, roles) in SERVICES.items()
    ]
    return {
        "realm": "lsk",
        "enabled": True,
        "sslRequired": "external",
        "registrationAllowed": False,
        "bruteForceProtected": True,
        "accessTokenLifespan": 300,
        "ssoSessionIdleTimeout": 1800,
        "roles": {"realm": [{"name": role} for role in ROLES]},
        "defaultRole": {"name": "default-roles-lsk", "composite": False},
        "clients": clients,
        "users": users,
        # tenant_id must be admin-only: a user able to edit it could move themselves to another tenant.
        "components": {
            "org.keycloak.userprofile.UserProfileProvider": [
                {
                    "providerId": "declarative-user-profile",
                    "config": {"kc.user.profile.config": [json.dumps(_profile())]},
                }
            ]
        },
    }


def _profile() -> dict[str, Any]:
    both = {"view": ["admin", "user"], "edit": ["admin", "user"]}
    return {
        "attributes": [
            {"name": "username", "permissions": both},
            {"name": "email", "permissions": both},
            {"name": "firstName", "permissions": both},
            {"name": "lastName", "permissions": both},
            {"name": "tenant_id", "permissions": {"view": ["admin"], "edit": ["admin"]}},
        ]
    }


if __name__ == "__main__":
    TARGET.write_text(json.dumps(realm(), indent=2) + "\n")
