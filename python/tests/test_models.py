# SPDX-License-Identifier: MIT
"""Shared-fixture tests for response models."""

from __future__ import annotations

import time
from typing import Any

import pytest
from conftest import load, make_response

from lws_client import (
    ODRL_PROFILE,
    SPEC_CORE,
    SPEC_WEBHOOK,
    AccessGrant,
    AccessPolicy,
    AccessRequest,
    AccessTarget,
    Action,
    AuthenticationError,
    Capability,
    ConflictError,
    Constraint,
    ContainerPage,
    ExposedMetadataCapability,
    Linkset,
    MoveCapability,
    Notification,
    Permission,
    ProblemDetails,
    ProtectedResourceMetadata,
    ProtocolError,
    ResourceMetadata,
    SearchPage,
    Service,
    StorageDescription,
    Subscription,
    TypeIndexPage,
    WebhookSubscriptionRequest,
    metadata_url,
    parse_notification,
    parse_token_response_expiry,
    realm_contains,
    same_origin,
    same_resource,
)
from lws_client.errors import error_for_response
from lws_client.linkset import LinksetDocument


def test_storage_description_fixture() -> None:
    fx = load("responses/storage-description.json")
    sd = StorageDescription.from_json(fx["body"], fx["url"])
    exp = fx["expected"]
    assert sd.id == exp["id"]
    assert list(sd.types) == exp["types"]
    assert sd.storage_root() == exp["storageRoot"]
    assert sd.notification_service() == exp["notificationService"]
    note = sd.service("NotificationService")
    assert note is not None and list(note.subscription_types) == exp["notificationSubscriptionTypes"]
    assert sd.type_index_service() == exp["typeIndexService"]
    assert sd.type_search_service() == exp["typeSearchService"]
    assert sd.access_request_service() == exp["accessRequestService"]
    assert sd.access_grant_service() == exp["accessGrantService"]
    grant_service = sd.service("AccessGrantService")
    assert grant_service is not None and grant_service.conforms_to == (ODRL_PROFILE,)
    assert len(sd.services) == exp["serviceCount"]
    assert [c.types[0] for c in sd.capabilities] == exp["capabilityTypes"]
    custom = sd.service(exp["customService"]["type"])
    assert custom is not None
    assert custom.id == exp["customService"]["id"]
    assert custom.service_endpoint == exp["customService"]["serviceEndpoint"]
    assert sd.capability("https://feature.example/PatchSupport") is not None
    assert sd.has_type("https://www.w3.org/ns/lws#Storage")
    check_move_capability(sd.move_capability(), exp["moveCapability"])
    check_exposed_metadata(sd.exposed_metadata_capability(), exp["exposedMetadataCapability"])
    check_conforms_to(sd, exp["conformsTo"])
    root = sd.service("StorageRoot")
    assert root is not None and root.conforms_to == (SPEC_CORE,)
    assert note.conforms_to == (SPEC_WEBHOOK,)


def check_conforms_to(sd: StorageDescription, exp: dict[str, Any]) -> None:
    def own(found: Service | Capability | None) -> list[str]:
        assert found is not None
        return list(found.conforms_to)

    assert {t: own(sd.service(t)) for t in exp["services"]} == exp["services"]
    assert {t: own(sd.capability(t)) for t in exp["capabilities"]} == exp["capabilities"]
    move = sd.move_capability()
    assert (None if move is None else list(move.conforms_to)) == exp["moveCapability"]
    exposed = sd.exposed_metadata_capability()
    found = None if exposed is None else list(exposed.conforms_to)
    assert found == exp["exposedMetadataCapability"]


VERSIONS = load("responses/storage-description.json")["specificationVersions"]


@pytest.mark.parametrize("case", VERSIONS, ids=[c["name"] for c in VERSIONS])
def test_specification_versions_fixture(case: dict[str, Any]) -> None:
    body = {"id": "https://storage.example/", "type": "Storage", "service": case["service"]}
    if case["capability"] is not None:
        body["capability"] = case["capability"]
    sd = StorageDescription.from_json(body)
    exp = case["expected"]
    assert len(sd.services) == exp["serviceCount"]
    if exp["storageRoot"] is None:
        with pytest.raises(ProtocolError):
            sd.storage_root()
    else:
        assert sd.storage_root() == exp["storageRoot"]
    check_conforms_to(sd, exp["conformsTo"])


def check_exposed_metadata(found: ExposedMetadataCapability | None, exp: dict[str, Any] | None) -> None:
    if exp is None:
        assert found is None
        return
    assert found is not None
    assert list(found.properties) == exp["properties"]
    if exp["exposes"] is not None:
        assert found.exposes(exp["exposes"])
    assert not found.exposes(exp["notExposed"])


EXPOSED_METADATA = load("responses/storage-description.json")["exposedMetadataCapabilities"]


@pytest.mark.parametrize("case", EXPOSED_METADATA, ids=[c["name"] for c in EXPOSED_METADATA])
def test_exposed_metadata_capability_fixture(case: dict[str, Any]) -> None:
    body: dict[str, Any] = {"id": "https://storage.example/", "type": "Storage"}
    if case["capability"] is not None:
        body["capability"] = case["capability"]
    sd = StorageDescription.from_json(body)
    check_exposed_metadata(sd.exposed_metadata_capability(), case["expected"])
    if case["expected"] is not None:
        found = sd.exposed_metadata_capability()
        assert found is not None and found.raw == case["capability"][0]


def check_move_capability(move: MoveCapability | None, exp: dict[str, Any] | None) -> None:
    if exp is None:
        assert move is None
        return
    assert move is not None
    assert list(move.applies_to) == exp["appliesTo"]
    assert move.preserves_identifier is exp["preservesIdentifier"]
    assert move.moves_data_resources is exp["movesDataResources"]
    assert move.moves_containers is exp["movesContainers"]


MOVE_CAPABILITIES = load("responses/storage-description.json")["moveCapabilities"]


@pytest.mark.parametrize("case", MOVE_CAPABILITIES, ids=[c["name"] for c in MOVE_CAPABILITIES])
def test_move_capability_fixture(case: dict[str, Any]) -> None:
    body: dict[str, Any] = {"id": "https://storage.example/", "type": "Storage"}
    if case["capability"] is not None:
        body["capability"] = case["capability"]
    check_move_capability(StorageDescription.from_json(body).move_capability(), case["expected"])
    if case["expected"] is not None:
        found = StorageDescription.from_json(body).capability("MoveResource")
        assert isinstance(found, Capability)
        assert MoveCapability.from_capability(found).raw == case["capability"][0]


def test_storage_description_invalid() -> None:
    invalid = load("responses/storage-description.json")["invalid"]
    with pytest.raises(ProtocolError):
        StorageDescription.from_json(invalid["notStorage"])
    sd = StorageDescription.from_json(invalid["noRoot"])
    with pytest.raises(ProtocolError):
        sd.storage_root()


def test_container_page_fixture() -> None:
    fx = load("responses/container-page.json")
    response = make_response(fx["url"], fx["status"], fx["headers"], fx["body"])
    page = ContainerPage.parse(ResourceMetadata.from_response(response), response.content)
    exp = fx["expected"]
    assert page.id == exp["id"]
    assert page.metadata.is_container is exp["isContainer"]
    assert page.total_items == exp["totalItems"]
    assert page.etag == exp["etag"]
    assert page.metadata.linkset == exp["linkset"]
    assert page.metadata.parent == exp["parent"]
    assert page.metadata.storage == exp["storage"]
    assert (page.first, page.next, page.prev, page.last) == (
        exp["first"], exp["next"], exp["prev"], exp["last"]
    )
    assert len(page.items) == len(exp["items"])
    for item, e in zip(page.items, exp["items"], strict=True):
        assert item.id == e["id"]
        assert item.is_container is e["isContainer"]
        assert item.is_data_resource is e["isDataResource"]
        assert item.format == e["format"]
        assert item.size == e["size"]
        assert [{"format": r.format, "size": r.size} for r in item.representations] == e["representations"]
        assert list(item.types) == e["types"]
        if "modified" in e and e["modified"] is not None:
            assert item.modified is not None
            assert item.modified.isoformat().replace("+00:00", "Z") == e["modified"]
        elif e.get("modified", "absent") is None:
            assert item.modified is None
        if "modifiedRaw" in e:
            assert item.modified_raw == e["modifiedRaw"]
        if "hasType" in e:
            assert item.has_type(e["hasType"])
        assert dict(item.properties) == e["properties"]
        assert list(item.properties) == list(e["properties"])
        for iri, value in e["properties"].items():
            assert item.property(iri) == value
        assert item.property("http://purl.org/dc/terms/description") is None


RESOURCE_METADATA = load("responses/resource-metadata.json")["cases"]


@pytest.mark.parametrize("case", RESOURCE_METADATA, ids=[c["name"] for c in RESOURCE_METADATA])
def test_resource_metadata_fixture(case: dict[str, Any]) -> None:
    response = make_response(case["url"], case["status"], case["headers"], None)
    meta = ResourceMetadata.from_response(response)
    exp = case["expected"]
    assert meta.linkset == exp["linkset"]
    assert meta.described_by == exp["describedBy"]
    assert meta.parent == exp["parent"]
    assert meta.storage == exp["storage"]
    assert list(meta.types) == exp["types"]
    assert meta.is_container is exp["isContainer"]
    assert meta.is_data_resource is exp["isDataResource"]
    assert len(meta.links) == exp["linkCount"]
    for rel, href in exp["link"].items():
        found = meta.link(rel)
        assert (found.href if found else None) == href, rel
    for rel, hrefs in exp["links"].items():
        assert [link.href for link in meta.links_for(rel)] == hrefs, rel


def test_container_page_rejects_wrong_media_type_and_non_container() -> None:
    fx = load("responses/container-page.json")
    bad = make_response(fx["url"], 200, {"content-type": "text/turtle"}, fx["body"])
    with pytest.raises(ProtocolError):
        ContainerPage.parse(ResourceMetadata.from_response(bad), bad.content)
    data = make_response(
        fx["url"], 200,
        {"content-type": "application/json",
         "link": "<https://www.w3.org/ns/lws#DataResource>; rel=\"type\""},
        {"id": "/x", "type": "DataResource"},
    )
    with pytest.raises(ProtocolError):
        ContainerPage.parse(ResourceMetadata.from_response(data), data.content)


def test_linkset_fixture() -> None:
    fx = load("responses/linkset.json")
    response = make_response(fx["url"], fx["status"], fx["headers"], fx["body"])
    doc = LinksetDocument(fx["url"], Linkset.from_json(response.json()),
                          ResourceMetadata.from_response(response))
    exp = fx["expected"]
    assert doc.url == exp["url"]
    assert doc.etag == exp["etag"]
    assert doc.allow == exp["allow"]
    assert doc.accept_patch == exp["acceptPatch"]
    assert len(doc.linkset.contexts) == exp["contexts"]
    assert doc.linkset.contexts[0].anchor == exp["anchor"]
    assert len(doc.linkset) == exp["linkCount"]
    assert len(doc.linkset.links()) == exp["linkCount"]
    for rel, targets in exp["targets"].items():
        assert doc.linkset.targets(rel) == targets
    assert doc.linkset.to_json() == fx["body"]  # lossless round trip
    op = exp["afterAdd"]["operation"]
    doc.linkset.add(op["anchor"], op["rel"], op["href"])
    assert doc.linkset.targets("license", op["anchor"]) == exp["afterAdd"]["licenseTargets"]
    assert doc.linkset.remove(op["anchor"], "license", op["href"]) == 1
    assert doc.linkset.to_json() == fx["body"]


def test_notification_fixture() -> None:
    fx = load("responses/notification.json")
    for key in ("single", "batch", "move"):
        n = parse_notification(fx[key])
        exp = fx[f"{key}Expected"]
        assert n.storage == exp["storage"]
        assert len(n.activities) == len(exp["activities"])
        for act, e in zip(n.activities, exp["activities"], strict=True):
            assert act.id == e["id"]
            assert list(act.types) == e["types"]
            assert act.object.id == e["objectId"]
            for flag in ("isCreate", "isUpdate", "isDelete", "isMove"):
                if flag in e:
                    attr = "is_" + flag[2:].lower()
                    assert getattr(act, attr) is e[flag]
            if "objectTypes" in e:
                assert list(act.object.types) == e["objectTypes"]
            for name in ("origin", "target", "actor"):
                if name in e:
                    assert getattr(act, name) == e[name]
            if "published" in e:
                assert act.published_raw == e["published"]
                assert act.published is not None
    with pytest.raises(ProtocolError):
        parse_notification(fx["invalid"])
    assert isinstance(parse_notification(b'{"type":"Notification","storage":"s","activity":[]}'),
                      Notification)


def _describe(doc: AccessRequest | AccessGrant) -> dict[str, Any]:
    """The first policy and its first permission, in the shape of access.json's expectations."""
    policy = doc.access[0]
    permission = policy.permissions[0]
    return {
        "id": doc.id,
        "types": list(doc.types),
        "storage": doc.storage,
        "inbox": doc.inbox,
        "policyTypes": list(policy.types),
        "uid": policy.uid,
        "profile": policy.profile,
        "actions": list(permission.actions),
        "assignee": permission.assignee,
        "assigner": permission.assigner,
        "targets": [
            {
                "collection": t.is_collection,
                "resource": t.resource,
                "source": t.source,
                "refinements": [[r.left_operand, r.operator] for r in t.refinements],
            }
            for t in permission.targets
        ],
        "constraints": [[c.left_operand, c.operator] for c in permission.constraints],
    }


def test_access_fixture() -> None:
    fx = load("responses/access.json")
    req = AccessRequest.from_json(fx["request"])
    assert _describe(req) == fx["expected"]["request"]
    assert req.to_json() == fx["request"]
    grant = AccessGrant.from_json(fx["grant"])
    assert _describe(grant) == fx["expected"]["grant"]
    assert grant.to_json() == fx["grant"]
    built = AccessRequest(
        storage="https://storage.example/",
        inbox="https://id.example/agent/inbox/",
        access=[
            AccessPolicy(
                uid="https://id.example/agent/requests/1#policy",
                permissions=[
                    Permission(
                        actions=[Action.READ, Action.CREATE],
                        assignee="https://id.example/agent",
                        targets=[AccessTarget.collection("https://storage.example/root/projects/")],
                        constraints=[
                            Constraint.purpose("https://purpose.example/collaboration"),
                            Constraint.not_after("2026-06-09T10:00:00Z"),
                        ],
                    )
                ],
            )
        ],
    )
    assert built.to_json() == fx["request"]
    with pytest.raises(ProtocolError):
        AccessGrant.from_json(fx["request"])


def test_access_earlier_drafts() -> None:
    fx = load("responses/access.json")["earlierDrafts"]
    req = AccessRequest.from_json(fx["request"])
    assert _describe(req) == fx["expected"]
    written = req.to_json()["access"][0]
    assert written["type"] == ["Request"]  # written again in the new shape
    assert written["profile"] == ODRL_PROFILE
    assert len(written["permission"]) == 1


def test_access_validation() -> None:
    target = [AccessTarget.single("https://s.example/a")]
    with pytest.raises(ValueError):
        Permission(actions=[], assignee="https://id.example/agent", targets=target)
    with pytest.raises(ValueError):
        Permission(actions=["read"], assignee="", targets=target)
    with pytest.raises(ValueError):
        AccessPolicy(permissions=[])
    with pytest.raises(ValueError):
        AccessRequest(storage="https://storage.example/", access=[])
    no_target = AccessPolicy(permissions=[Permission(actions=["read"], assignee="x")])
    with pytest.raises(ValueError):
        AccessRequest(storage="https://s.example/", access=[no_target]).to_json()
    unassigned = AccessPolicy(permissions=[Permission(actions=["read"], assignee="x", targets=target)])
    with pytest.raises(ValueError, match="assigner"):
        AccessGrant(storage="https://s.example/", access=[unassigned]).to_json()
    assert AccessRequest(storage="https://s.example/", access=[unassigned]).to_json()["access"][0][
        "type"
    ] == ["Request"]


#: access.json's factory names, as the Python factories are named.
FACTORIES = {
    "purpose": Constraint.purpose,
    "purposeAnyOf": Constraint.purpose_any_of,
    "client": Constraint.client,
    "notBefore": Constraint.not_before,
    "notAfter": Constraint.not_after,
    "format": Constraint.format,
    "formatAnyOf": Constraint.format_any_of,
    "type": Constraint.resource_type,
    "typeAnyOf": Constraint.resource_type_any_of,
}


def test_constraint_factories() -> None:
    from datetime import datetime, timezone

    for case in load("responses/access.json")["factories"]:
        arg = case["args"][0]
        factory = FACTORIES[case["factory"]]
        built = factory(*arg) if isinstance(arg, list) else factory(arg)
        assert built.to_json() == case["json"], case["factory"]
    assert Constraint.not_before(datetime(2026, 3, 9, 12, tzinfo=timezone.utc)).to_json() == {
        "leftOperand": "dateTime",
        "operator": "gteq",
        "rightOperand": {"@value": "2026-03-09T12:00:00Z", "type": "xsd:dateTime"},
    }


def test_type_index_and_search_fixture() -> None:
    fx = load("responses/type-index.json")
    ti = fx["typeIndex"]
    resp = make_response(ti["url"], 200, ti["headers"], ti["body"])
    page = TypeIndexPage.parse(ResourceMetadata.from_response(resp), resp.content)
    assert page.total_items == ti["expected"]["totalItems"]
    assert list(page.types) == ti["expected"]["types"]
    assert page.next == ti["expected"]["next"]
    se = fx["search"]
    resp = make_response(se["url"], 200, se["headers"], se["body"])
    sp = SearchPage.parse(ResourceMetadata.from_response(resp), resp.content)
    assert sp.total_items == se["expected"]["totalItems"]
    assert [i.id for i in sp.items] == se["expected"]["ids"]
    assert sp.next == se["expected"]["next"]
    assert sp.items[2].is_container
    assert sp.id == (se["body"].get("id") or se["url"])


def test_oauth_fixture() -> None:
    fx = load("responses/oauth.json")
    for case in fx["metadataUrls"]:
        assert metadata_url(case["issuer"]) == case["url"]
    for case in fx["realmChecks"]:
        assert realm_contains(case["realm"], case["url"]) is case["contained"], case
    for case in fx["originChecks"]:
        assert same_origin(case["a"], case["b"]) is case["sameOrigin"], case
        assert same_origin(case["b"], case["a"]) is case["sameOrigin"], case
    for case in fx["resourceChecks"]:
        assert same_resource(case["requested"], case["resource"]) is case["identical"], case
    now = time.time()
    assert parse_token_response_expiry(fx["tokenResponse"]["body"], now) == pytest.approx(
        now + fx["tokenResponse"]["expectedExpiresIn"]
    )
    assert parse_token_response_expiry(fx["tokenResponseNoExpiry"]["body"], now) == fx[
        "tokenResponseNoExpiry"
    ]["expectedExp"]


def test_problem_details_fixture() -> None:
    fx = load("responses/problem-details.json")
    resp = make_response("https://storage.example/alice/notes/", fx["status"], fx["headers"],
                         fx["body"], method="DELETE")
    err = error_for_response(resp)
    assert isinstance(err, ConflictError)
    assert err.status == 409
    exp = fx["expected"]
    assert isinstance(err.problem, ProblemDetails)
    assert (err.problem.type, err.problem.title, err.problem.detail, err.problem.instance) == (
        exp["type"], exp["title"], exp["detail"], exp["instance"]
    )
    assert dict(err.problem.extensions) == exp["extension"]
    assert "container is not empty" in str(err)


def test_subscription_fixture() -> None:
    fx = load("responses/subscription.json")
    req = WebhookSubscriptionRequest(fx["input"]["topics"], fx["input"]["inbox"],
                                     fx["input"]["expires"])
    assert req.to_json() == fx["expectedRequestBody"]
    sub = Subscription.from_json(fx["response"]["body"])
    assert (sub.type, sub.subscription, sub.expires_raw) == (
        fx["expected"]["type"], fx["expected"]["subscription"], fx["expected"]["expires"]
    )
    assert sub.expires is not None


def test_protected_resource_metadata_fixture() -> None:
    fx = load("responses/oauth.json")
    case = fx["protectedResourceMetadata"]
    prm = ProtectedResourceMetadata.from_json(case["body"])
    assert prm.resource == case["expected"]["resource"]
    assert list(prm.authorization_servers) == case["expected"]["authorizationServers"]
    assert prm.raw == case["body"]  # unknown members are kept
    invalid = fx["protectedResourceMetadataInvalid"]
    for name, body in invalid.items():
        if name == "description":
            continue
        with pytest.raises(AuthenticationError):
            ProtectedResourceMetadata.from_json(body)
