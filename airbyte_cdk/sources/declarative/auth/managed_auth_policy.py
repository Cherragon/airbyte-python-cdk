#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#
"""Resolve deployment-owned authenticator approvals against the effective manifest.

References are resolved by the ordinary CDK before this policy is compiled. Authorization uses
JSON Pointer locations, not names, user configuration, or a secret placeholder. The factory sees
Pydantic models (including copies used by parent streams), so compile paths to exact model
fingerprints and reject ambiguous partial approval of identical components.
"""

import json
import re
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Dict, Mapping, NoReturn, Optional, Set, Type

import requests
from pydantic.v1 import BaseModel

from airbyte_cdk.models import FailureType
from airbyte_cdk.sources.declarative.auth.managed_oauth import (
    ManagedCredentials,
    ManagedCredentialsError,
    ManagedOauth2Authenticator,
)
from airbyte_cdk.sources.declarative.auth.selective_authenticator import SelectiveAuthenticator
from airbyte_cdk.sources.declarative.auth.token import ApiKeyAuthenticator, BearerAuthenticator
from airbyte_cdk.sources.declarative.auth.token_provider import TokenProvider
from airbyte_cdk.sources.declarative.interpolation.interpolated_string import InterpolatedString
from airbyte_cdk.sources.declarative.models.declarative_component_schema import (
    ApiKeyAuthenticator as ApiKeyModel,
)
from airbyte_cdk.sources.declarative.models.declarative_component_schema import (
    BearerAuthenticator as BearerModel,
)
from airbyte_cdk.sources.declarative.models.declarative_component_schema import (
    OAuthAuthenticator as OAuthModel,
)
from airbyte_cdk.sources.declarative.models.declarative_component_schema import (
    SelectiveAuthenticator as SelectiveModel,
)
from airbyte_cdk.sources.declarative.models.declarative_component_schema import (
    SessionTokenAuthenticator as SessionModel,
)
from airbyte_cdk.sources.declarative.requesters.request_option import RequestOptionType
from airbyte_cdk.sources.declarative.spec.spec import Spec
from airbyte_cdk.sources.streams.managed_request import ManagedRequestAuthenticator

REQUEST_AUTHORIZATION_HEADER = "RequestAuthorizationHeader"

_MODELS: Dict[str, Type[BaseModel]] = {
    "OAuthAuthenticator": OAuthModel,
    "SessionTokenAuthenticator": SessionModel,
    "BearerAuthenticator": BearerModel,
    "ApiKeyAuthenticator": ApiKeyModel,
}


def reject(message: str) -> NoReturn:
    raise ManagedCredentialsError(
        message="This managed connector release cannot use the approved credential.",
        internal_message=message,
        failure_type=FailureType.config_error,
    )


def fingerprint(model: BaseModel) -> str:
    return model.json(by_alias=True, sort_keys=True, separators=(",", ":"))


def _escape(part: Any) -> str:
    return str(part).replace("~", "~0").replace("/", "~1")


def unchanged_managed_config(spec: Optional[Spec], config: Mapping[str, Any]) -> Dict[str, Any]:
    supplied = deepcopy(dict(config))
    if spec is not None and spec.config_migrations:
        original = json.dumps(supplied, sort_keys=True, allow_nan=False)
        spec.migrate_config(supplied)
        if json.dumps(supplied, sort_keys=True, allow_nan=False) != original:
            reject("The supplied managed configuration would be changed by a config migration.")
    return supplied


@dataclass(frozen=True)
class _ResolvedSurface:
    authenticators: Mapping[str, BaseModel]
    identities: Set[str]
    selectors: Mapping[str, str]
    observed_types: Set[str]


class ManagedAuthPolicy:
    def __init__(
        self,
        credentials: ManagedCredentials,
        manifest: Mapping[str, Any],
        config: Optional[Mapping[str, Any]] = None,
        *,
        check_config_migrations: bool = False,
    ) -> None:
        if credentials.scope is None:
            reject("Missing managed operation scope.")
        surface = self._resolve_surface(
            manifest, config or {}, dict(credentials.scope.authenticators), check_config_migrations
        )
        self._identities = frozenset(surface.identities)
        self._selectors = surface.selectors
        self.credentials = credentials

    @classmethod
    def inspect_candidate(
        cls, manifest: Mapping[str, Any], config: Mapping[str, Any]
    ) -> Mapping[str, BaseModel]:
        """Find candidate token injection sites using the runtime's approval rules."""
        return cls._resolve_surface(manifest, config, None, True).authenticators

    @classmethod
    def inspect_authenticator_types(
        cls, manifest: Mapping[str, Any], config: Mapping[str, Any]
    ) -> Set[str]:
        """List selected requester authentication types, including native types."""
        return cls._resolve_surface(manifest, config, {}, True, observe_only=True).observed_types

    @classmethod
    def _resolve_surface(
        cls,
        manifest: Mapping[str, Any],
        config: Mapping[str, Any],
        approved: Optional[Mapping[str, str]],
        check_config_migrations: bool,
        *,
        observe_only: bool = False,
    ) -> _ResolvedSurface:
        occurrences: Dict[str, Set[str]] = {}
        selected: Dict[str, BaseModel] = {}
        selected_paths: Dict[str, Set[str]] = {}
        selectors: Dict[str, str] = {}
        observed: Set[str] = set()

        def walk(node: Any, path: str, is_requester_authenticator: bool = False) -> None:
            if isinstance(node, dict):
                kind = node.get("type")
                if (
                    not observe_only
                    and isinstance(kind, str)
                    and (kind.startswith("Custom") or kind == "DynamicDeclarativeStream")
                ):
                    reject(
                        "Custom components and dynamically generated streams are not approved for managed credentials."
                    )
                is_candidate = approved is None and is_requester_authenticator and kind != "NoAuth"
                if (
                    is_candidate
                    and (not isinstance(kind, str) or kind not in _MODELS)
                    and kind != "SelectiveAuthenticator"
                ):
                    reject("An active requester uses an unsupported token authenticator.")
                if (
                    is_requester_authenticator
                    and isinstance(kind, str)
                    and kind != "SelectiveAuthenticator"
                ):
                    observed.add(kind)
                elif kind == "HttpRequester" and not node.get("authenticator"):
                    observed.add("NoAuth")
                if observe_only and kind == "HttpRequester":
                    headers = node.get("request_headers")
                    if isinstance(headers, dict) and any(
                        isinstance(name, str) and name.lower() == "authorization"
                        for name in headers
                    ):
                        observed.add(REQUEST_AUTHORIZATION_HEADER)
                if isinstance(kind, str) and kind in _MODELS and not observe_only:
                    model = _MODELS[kind].parse_obj(node)
                    identity = fingerprint(model)
                    occurrences.setdefault(identity, set()).add(path)
                    if is_candidate or (approved is not None and path in approved):
                        if (
                            not is_requester_authenticator
                            or not path.startswith("/streams/")
                            or (approved is not None and kind != approved[path])
                        ):
                            reject(
                                "An approved authenticator path does not resolve to a supported requester authenticator."
                            )
                        cls._validate_model(model)
                        selected[path] = model
                        selected_paths.setdefault(identity, set()).add(path)
                        # Managed authenticators replace the entire login, including a
                        # session authenticator's native login requester.
                        return
                if kind == "SelectiveAuthenticator":
                    selector = SelectiveModel.parse_obj(node)
                    key = cls._selected_key(selector, config)
                    selectors[fingerprint(selector)] = key
                    walk(
                        node["authenticators"][key],
                        f"{path}/authenticators/{_escape(key)}",
                        is_requester_authenticator,
                    )
                    return
                for key, child in node.items():
                    # Parameters are data. Definitions were expanded by the resolver
                    # and are not executed directly.
                    if key not in ("$parameters", "definitions"):
                        walk(
                            child,
                            path + "/" + _escape(key),
                            kind == "HttpRequester" and key == "authenticator",
                        )
            elif isinstance(node, list):
                for i, child in enumerate(node):
                    walk(child, path + "/" + str(i))

        if not observe_only and manifest.get("dynamic_streams"):
            reject("Dynamic streams require a separately qualified managed runtime.")
        rules = (manifest.get("spec") or {}).get("config_normalization_rules") or {}
        if not observe_only and (
            rules.get("transformations")
            or (rules.get("config_migrations") and not check_config_migrations)
            or (manifest.get("check") or {}).get("config_overrides")
        ):
            reject(
                "Config migrations, transformations and check overrides are not qualified for managed credentials."
            )
        # Include executable components outside the approved paths in the collision
        # scan, such as a separate login requester or an API budget component.
        walk(dict(manifest), "")
        if approved is not None and selected.keys() != approved.keys():
            reject(
                "One or more approved authenticator paths are missing or inactive in the resolved manifest."
            )
        for identity, paths in selected_paths.items():
            if occurrences[identity] != paths:
                reject(
                    "An authenticator identity is shared by an unapproved component; approve all intended locations or use a distinct release."
                )
        return _ResolvedSurface(selected, set(selected_paths), selectors, observed)

    @staticmethod
    def _selected_key(model: SelectiveModel, config: Mapping[str, Any]) -> str:
        try:
            selected = SelectiveAuthenticator.select_key(config, model.authenticator_selection_path)
        except ValueError:
            reject("A managed authenticator selection is missing or ambiguous.")
        if selected not in model.authenticators:
            reject("The selected managed authentication option is not available in this release.")
        return selected

    def selected_authenticator(self, model: SelectiveModel, config: Mapping[str, Any]) -> BaseModel:
        key = self._selected_key(model, config)
        if self._selectors.get(fingerprint(model)) != key:
            reject(
                "The authenticator selection differs from the managed operation's effective manifest."
            )
        return model.authenticators[key]

    @staticmethod
    def _validate_model(model: BaseModel) -> None:
        if isinstance(model, OAuthModel):
            if (
                model.refresh_token_updater
                or model.profile_assertion
                or model.use_profile_assertion
                or not model.refresh_token
                or model.grant_type != "refresh_token"
                or model.access_token_value
            ):
                reject(
                    "Only regular OAuth refresh-token authentication is qualified for managed tokens."
                )
        elif isinstance(model, BearerModel):
            if not re.fullmatch(
                r"""\s*\{\{\s*config(?:\s*\[\s*['"][^'"]+['"]\s*\]|\.[A-Za-z_][A-Za-z0-9_]*)+\s*\}\}\s*""",
                model.api_token,
            ):
                reject("Managed bearer authentication requires a direct token field.")
        elif isinstance(model, ApiKeyModel):
            # Only simple direct config lookup with optional literal affixes. Do not reinterpret
            # arbitrary provider expressions, functions or compound credentials.
            if not model.api_token or not re.fullmatch(
                r"""[^{}]*\{\{\s*config(?:\s*\[\s*['"][^'"]+['"]\s*\]|\.[A-Za-z_][A-Za-z0-9_]*)+\s*\}\}[^{}]*""",
                model.api_token,
            ):
                reject(
                    "Managed API-key authentication requires a direct token field with optional literal affixes."
                )
            if model.inject_into is not None and model.inject_into.inject_into.value != "header":
                reject("Managed API-key authentication currently requires header injection.")
        elif isinstance(model, SessionModel):
            auth = model.request_authentication
            if auth.type != "Bearer":
                if auth.inject_into.inject_into.value != "header":
                    reject(
                        "Managed session-token authentication currently requires bearer or header injection."
                    )
                if not re.fullmatch(
                    r"[^{}]*\{\{\s*session_token\s*\}\}[^{}]*",
                    auth.api_token or "{{ session_token }}",
                ):
                    reject(
                        "Managed session-token templates must contain exactly one session token and optional literal affixes."
                    )

    def credentials_for(self, model: BaseModel) -> Optional[ManagedCredentials]:
        if type(model) in _MODELS.values() and fingerprint(model) in self._identities:
            return self.credentials
        return None


@dataclass
class ManagedTokenProvider(TokenProvider):
    authenticator: ManagedOauth2Authenticator

    def get_token(self) -> str:
        return self.authenticator.get_access_token()


@dataclass
class ManagedBearerAuthenticator(BearerAuthenticator, ManagedRequestAuthenticator):
    def credential_time_remaining(self) -> float:
        assert isinstance(self.token_provider, ManagedTokenProvider)
        return self.token_provider.authenticator.credential_time_remaining()

    def authorize_for_send(self, request: requests.PreparedRequest) -> None:
        self(request)
        self.credential_time_remaining()

    def replace_rejected_token(self, request: requests.PreparedRequest) -> None:
        assert isinstance(self.token_provider, ManagedTokenProvider)
        self.token_provider.authenticator.replace_rejected_token(request)


@dataclass
class ManagedApiKeyAuthenticator(ApiKeyAuthenticator, ManagedRequestAuthenticator):
    """Keep stock header injection, including approved session-token templates."""

    managed: ManagedTokenProvider
    template: Optional[str] = None
    template_parameters: Optional[Mapping[str, Any]] = None

    def credential_time_remaining(self) -> float:
        return self.managed.authenticator.credential_time_remaining()

    def authorize_for_send(self, request: requests.PreparedRequest) -> None:
        self(request)
        self.credential_time_remaining()

    def __post_init__(self, parameters: Mapping[str, Any]) -> None:
        if self.request_option.inject_into != RequestOptionType.header:
            reject("Managed API-key token injection must be a header.")

    def replace_rejected_token(self, request: requests.PreparedRequest) -> None:
        def was_sent(value: str) -> bool:
            formatted = (
                InterpolatedString.create(
                    self.template, parameters=self.template_parameters or {}
                ).eval(self.config, session_token=value)
                if self.template
                else value
            )
            options: Dict[str, Any] = {}
            self.request_option.inject_into_request(options, str(formatted), self.config)
            return any(
                request.headers.get(name) == str(expected) for name, expected in options.items()
            )

        self.managed.authenticator.replace_rejected_value(was_sent)
