# SPDX-License-Identifier: MIT
"""Access requests and access grants (lws10-access, the LWS Access Requests and Grants), whose
policies follow the LWS ODRL Access Profile (lws10-odrl-profile), an ODRL profile since
15 December 2026: each policy an ODRL ``Request`` (in a request) or ``Agreement`` (in a grant)
made of permissions."""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ._util import as_list, format_datetime, string_list
from .constants import (
    LWS_CONTEXT,
    ODRL_CONTEXT,
    ODRL_PROFILE,
    TYPE_ACCESS_GRANT,
    TYPE_ACCESS_POLICY,
    TYPE_ACCESS_REQUEST,
    TYPE_AGREEMENT,
    TYPE_ASSET_COLLECTION,
    TYPE_REQUEST,
    XSD_DATE_TIME,
    Operand,
    Operator,
)
from .errors import ProtocolError

__all__ = [
    "Constraint",
    "AccessTarget",
    "Permission",
    "AccessPolicy",
    "AccessRequest",
    "AccessGrant",
]

_ODRL_NS = "http://www.w3.org/ns/odrl/2/"


def _node(uri: str) -> dict[str, str]:
    return {"id": uri}


def _date_time(when: datetime | str) -> dict[str, str]:
    return {"@value": format_datetime(when), "type": XSD_DATE_TIME}


@dataclass(frozen=True, slots=True)
class Constraint:
    """An ODRL constraint, or a refinement of an asset collection, which has the same shape:
    ``leftOperand``, ``operator`` and ``rightOperand``. A ``rightOperand`` that is a URI is a node
    object ``{"id": …}``, a plain string an ``xsd:string``, and other values value objects
    ``{"@value": …, "type": …}``; it is kept as received."""

    left_operand: str
    operator: str
    right_operand: Any

    def to_json(self) -> dict[str, Any]:
        return {
            "leftOperand": self.left_operand,
            "operator": self.operator,
            "rightOperand": copy.deepcopy(self.right_operand),
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> Constraint:
        return cls(
            str(data.get("leftOperand", "")),
            str(data.get("operator", "")),
            copy.deepcopy(data.get("rightOperand")),
        )

    # constraints ------------------------------------------------------------------------

    @classmethod
    def purpose(cls, uri: str) -> Constraint:
        """``purpose eq {"id": uri}`` — the intended use of the access."""
        return cls(Operand.PURPOSE, Operator.EQ, _node(uri))

    @classmethod
    def purpose_any_of(cls, *uris: str) -> Constraint:
        return cls(Operand.PURPOSE, Operator.IS_ANY_OF, [_node(u) for u in uris])

    @classmethod
    def client(cls, client_id: str) -> Constraint:
        """``client eq client_id`` — the client application, by the client identifier in the
        agent's authentication credential (a string)."""
        return cls(Operand.CLIENT, Operator.EQ, client_id)

    @classmethod
    def not_before(cls, when: datetime | str) -> Constraint:
        """``dateTime gteq when`` — start of a time window (an ``xsd:dateTime`` value object)."""
        return cls(Operand.DATE_TIME, Operator.GTEQ, _date_time(when))

    @classmethod
    def not_after(cls, when: datetime | str) -> Constraint:
        """``dateTime lteq when`` — end of a time window (an ``xsd:dateTime`` value object)."""
        return cls(Operand.DATE_TIME, Operator.LTEQ, _date_time(when))

    # refinements (of an asset collection) ----------------------------------------------

    @classmethod
    def format(cls, media_type: str) -> Constraint:
        """``format eq media_type`` — a refinement: the media type of a member."""
        return cls(Operand.FORMAT, Operator.EQ, media_type)

    @classmethod
    def format_any_of(cls, *media_types: str) -> Constraint:
        return cls(Operand.FORMAT, Operator.IS_ANY_OF, list(media_types))

    @classmethod
    def resource_type(cls, uri: str) -> Constraint:
        """``type eq {"id": uri}`` — a refinement: a type of a member (its ``rel="type"``
        links)."""
        return cls(Operand.TYPE, Operator.EQ, _node(uri))

    @classmethod
    def resource_type_any_of(cls, *uris: str) -> Constraint:
        return cls(Operand.TYPE, Operator.IS_ANY_OF, [_node(u) for u in uris])


def _constraints(value: Any) -> tuple[Constraint, ...]:
    return tuple(Constraint.from_json(c) for c in as_list(value) if isinstance(c, dict))


def _is_asset_collection(types: Sequence[str]) -> bool:
    return any(
        t in (TYPE_ASSET_COLLECTION, _ODRL_NS + TYPE_ASSET_COLLECTION, "odrl:" + TYPE_ASSET_COLLECTION)
        for t in types
    )


@dataclass(frozen=True, slots=True)
class AccessTarget:
    """What a permission applies to: one Storage Resource (``resource``; a container as a single
    resource does not cover its members), or the asset collection of a container (``source``):
    the container and everything in it that satisfies every refinement."""

    resource: str | None = None
    source: str | None = None
    refinements: Sequence[Constraint] = ()

    @classmethod
    def single(cls, uri: str) -> AccessTarget:
        """A single Storage Resource (the contract's ``AccessTarget.resource(uri)``)."""
        return cls(resource=uri)

    @classmethod
    def collection(cls, container: str, *refinements: Constraint) -> AccessTarget:
        """The asset collection of ``container``, narrowed by ``refinements``."""
        return cls(source=container, refinements=tuple(refinements))

    @property
    def is_collection(self) -> bool:
        return self.source is not None

    def to_json(self) -> str | dict[str, Any]:
        if self.source is not None:
            out: dict[str, Any] = {"type": TYPE_ASSET_COLLECTION, "source": self.source}
            if self.refinements:
                out["refinement"] = [r.to_json() for r in self.refinements]
            return out
        if not self.resource:
            raise ValueError("an access target needs a resource or a source container")
        return self.resource

    @classmethod
    def from_json(cls, value: Any) -> AccessTarget | None:
        """A target value: a URI string, or an ``AssetCollection`` object with a string
        ``source``; anything else is ``None`` (skipped)."""
        if isinstance(value, str):
            return cls(resource=value)
        if (
            isinstance(value, Mapping)
            and isinstance(value.get("source"), str)
            and _is_asset_collection(string_list(value.get("type")))
        ):
            return cls(source=value["source"], refinements=_constraints(value.get("refinement")))
        return None


def _targets(value: Any) -> tuple[AccessTarget, ...]:
    targets = (AccessTarget.from_json(t) for t in as_list(value))
    return tuple(t for t in targets if t is not None)


_PERMISSION_KEYS = {"action", "assignee", "assigner", "target", "constraint"}


@dataclass(frozen=True, slots=True)
class Permission:
    """An ODRL permission: what may be done (``actions``), by whom (``assignee``), granted by
    whom (``assigner``, REQUIRED in a grant), to what (``targets``), under which
    ``constraints``."""

    actions: Sequence[str]
    assignee: str
    targets: Sequence[AccessTarget] = ()
    assigner: str | None = None
    constraints: Sequence[Constraint] = ()
    extra: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.actions:
            raise ValueError("a permission needs at least one action")
        if not self.assignee:
            raise ValueError("a permission needs an assignee")

    def to_json(self) -> dict[str, Any]:
        if not self.targets:
            raise ValueError("a permission needs at least one target")
        out: dict[str, Any] = {"action": list(self.actions)}
        if self.assigner:
            out["assigner"] = self.assigner
        out["assignee"] = self.assignee
        targets = [t.to_json() for t in self.targets]
        out["target"] = targets[0] if len(targets) == 1 else targets
        if self.constraints:
            out["constraint"] = [c.to_json() for c in self.constraints]
        out.update(copy.deepcopy(dict(self.extra)))
        return out

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> Permission:
        assigner = data.get("assigner")
        try:
            return cls(
                actions=string_list(data.get("action")),
                assignee=str(data.get("assignee", "")),
                targets=_targets(data.get("target")),
                assigner=assigner if isinstance(assigner, str) else None,
                constraints=_constraints(data.get("constraint")),
                extra={k: v for k, v in data.items() if k not in _PERMISSION_KEYS},
            )
        except ValueError as exc:
            raise ProtocolError(f"invalid permission: {exc}") from exc


_POLICY_KEYS = {"type", "uid", "profile", "permission"}
_EARLIER_POLICY_KEYS = {"type", "action", "assignee", "target", "constraint"}


@dataclass(frozen=True, slots=True)
class AccessPolicy:
    """One entry of ``access``: an ODRL ``Request`` (in a request) or ``Agreement`` (in a grant)
    with its ``permissions``. ``types`` and ``profile`` default to the document's policy type and
    the profile's URL when written."""

    permissions: Sequence[Permission]
    uid: str | None = None
    profile: str | None = None
    types: Sequence[str] = ()
    extra: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.permissions:
            raise ValueError("an access policy needs at least one permission")

    def to_json(self, policy_type: str = TYPE_REQUEST) -> dict[str, Any]:
        """The policy as written in a document whose policies are ``policy_type``. A policy read
        in the earlier shape is written in the new one: ``AccessPolicy`` gives way to the ODRL
        type, and it gets the profile."""
        types = [t for t in self.types if t not in _earlier_policy_types()]
        if policy_type not in types:
            types.insert(0, policy_type)
        out: dict[str, Any] = {"type": types}
        if self.uid:
            out["uid"] = self.uid
        out["profile"] = self.profile or ODRL_PROFILE
        out["permission"] = [p.to_json() for p in self.permissions]
        out.update(copy.deepcopy(dict(self.extra)))
        return out

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> AccessPolicy:
        """Parse a policy. One of the drafts before 15 December 2026 (``type`` ``AccessPolicy``,
        or no ``permission``) reads as a policy of one permission whose targets are its
        ``target.value`` URIs, single resources."""
        try:
            if isinstance(data.get("permission"), list):
                uid = data.get("uid")
                profile = data.get("profile")
                return cls(
                    permissions=tuple(
                        Permission.from_json(p) for p in data["permission"] if isinstance(p, dict)
                    ),
                    uid=uid if isinstance(uid, str) else None,
                    profile=profile if isinstance(profile, str) else None,
                    types=string_list(data.get("type")),
                    extra={k: v for k, v in data.items() if k not in _POLICY_KEYS},
                )
            target = data.get("target")
            values = string_list(target.get("value")) if isinstance(target, Mapping) else []
            permission = Permission(
                actions=string_list(data.get("action")),
                assignee=str(data.get("assignee", "")),
                targets=tuple(AccessTarget(resource=v) for v in values),
                constraints=_constraints(data.get("constraint")),
            )
            return cls(
                permissions=(permission,),
                types=string_list(data.get("type")),
                extra={k: v for k, v in data.items() if k not in _EARLIER_POLICY_KEYS},
            )
        except ValueError as exc:
            raise ProtocolError(f"invalid access policy: {exc}") from exc


def _earlier_policy_types() -> tuple[str, ...]:
    return (
        TYPE_ACCESS_POLICY,
        "lws:" + TYPE_ACCESS_POLICY,
        "https://www.w3.org/ns/lws#" + TYPE_ACCESS_POLICY,
    )


def _parse_common(data: Mapping[str, Any], required_type: str) -> dict[str, Any]:
    if not isinstance(data, Mapping):
        raise ProtocolError("access document must be a JSON object")
    types = string_list(data.get("type"))
    if required_type not in types:
        raise ProtocolError(f"document is not an {required_type}")
    storage = data.get("storage")
    if not isinstance(storage, str):
        raise ProtocolError(f"{required_type} has no 'storage'")
    inbox = data.get("inbox")
    doc_id = data.get("id")
    known = {"@context", "id", "type", "storage", "inbox", "access"}
    return {
        "storage": storage,
        "access": tuple(
            AccessPolicy.from_json(p) for p in as_list(data.get("access")) if isinstance(p, dict)
        ),
        "inbox": inbox if isinstance(inbox, str) else None,
        "types": types,
        "id": doc_id if isinstance(doc_id, str) else None,
        "extra": {k: v for k, v in data.items() if k not in known},
    }


@dataclass(frozen=True, slots=True)
class _AccessDocument:
    storage: str
    access: Sequence[AccessPolicy]
    inbox: str | None = None
    types: Sequence[str] = ()
    extra: Mapping[str, Any] = field(default_factory=dict)
    #: The document's URL, when it has one (as read from a service).
    id: str | None = None

    _REQUIRED_TYPE = ""
    _POLICY_TYPE = TYPE_REQUEST

    def __post_init__(self) -> None:
        if not self.storage:
            raise ValueError("'storage' is required")
        if not self.access:
            raise ValueError("at least one access policy is required")

    def _check(self) -> None:
        """Further requirements on a document about to be written."""

    def to_json(self) -> dict[str, Any]:
        self._check()
        types = list(self.types) or [self._REQUIRED_TYPE]
        if self._REQUIRED_TYPE not in types:
            types.insert(0, self._REQUIRED_TYPE)
        out: dict[str, Any] = {"@context": [LWS_CONTEXT, ODRL_CONTEXT]}
        if self.id is not None:
            out["id"] = self.id
        out["type"] = types
        if self.inbox is not None:
            out["inbox"] = self.inbox
        out["storage"] = self.storage
        out["access"] = [p.to_json(self._POLICY_TYPE) for p in self.access]
        out.update(copy.deepcopy(dict(self.extra)))
        return out


@dataclass(frozen=True, slots=True)
class AccessRequest(_AccessDocument):
    """A request by an agent for access to resources; its policies are ODRL ``Request``s."""

    _REQUIRED_TYPE = TYPE_ACCESS_REQUEST
    _POLICY_TYPE = TYPE_REQUEST

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> AccessRequest:
        try:
            return cls(**_parse_common(data, TYPE_ACCESS_REQUEST))
        except ValueError as exc:
            raise ProtocolError(f"invalid access request: {exc}") from exc


@dataclass(frozen=True, slots=True)
class AccessGrant(_AccessDocument):
    """A storage controller's record of access granted to an agent; its policies are ODRL
    ``Agreement``s, whose permissions name their ``assigner``."""

    _REQUIRED_TYPE = TYPE_ACCESS_GRANT
    _POLICY_TYPE = TYPE_AGREEMENT

    def _check(self) -> None:
        for policy in self.access:
            for permission in policy.permissions:
                if not permission.assigner:
                    raise ValueError("a permission of an access grant needs an assigner")

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> AccessGrant:
        try:
            return cls(**_parse_common(data, TYPE_ACCESS_GRANT))
        except ValueError as exc:
            raise ProtocolError(f"invalid access grant: {exc}") from exc
