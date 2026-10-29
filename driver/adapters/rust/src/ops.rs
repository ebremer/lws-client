// SPDX-License-Identifier: MIT
//! The operations of driver/PROTOCOL.md section 5, each a call of the library's own operation
//! with the library's own options.

use std::time::Duration;

use futures_util::TryStreamExt as _;
use http::{HeaderMap, HeaderName, HeaderValue};
use lws_client::auth::TokenExchangeAuthenticatorBuilder;
use lws_client::crypto::{Jwk, SigningKey};
use lws_client::{
    AccessGrant, AccessRequest, BearerTokenAuthenticator, Client, Link, Linkset, LwsStream,
    OpenIdCredentials, SamlCredentials, SelfSignedCredentials, TokenExchangeAuthenticator,
    WebhookSubscriptionRequest, WebhookVerifier,
};
use serde_json::{Map, Value, json};

use crate::Args;
use crate::args::{
    self, limit, optional_array, optional_bool, optional_index, optional_positive, optional_str,
    required_array, required_object, required_str,
};
use crate::errors::Failure;
use crate::results::{self, Object};

type Result<T> = std::result::Result<T, Failure>;

/// Every operation this adapter implements, in the order of PROTOCOL.md section 5.
pub(crate) const OPERATIONS: &[&str] = &[
    "configure",
    "discover_storage",
    "head",
    "read",
    "list_container",
    "create",
    "create_container",
    "update",
    "patch",
    "delete",
    "read_linkset",
    "update_linkset",
    "patch_linkset",
    "move",
    "request_access",
    "get_access_request",
    "list_access_requests",
    "cancel_access_request",
    "grant_access",
    "get_access_grant",
    "list_access_grants",
    "revoke_access_grant",
    "subscribe",
    "list_subscriptions",
    "get_subscription",
    "unsubscribe",
    "verify_notification",
    "list_types",
    "search",
    "shutdown",
];

/// The kinds of `configure` authentication the library supports (PROTOCOL.md section 5.1).
pub(crate) const AUTH: &[&str] = &["none", "bearer", "cid", "openid", "saml"];

/// Pulls at most `limit + 1` items from a lazy sequence: the first `limit`, and whether there
/// was one more.
async fn take<T>(mut stream: LwsStream<T>, limit: usize) -> Result<(Vec<T>, bool)> {
    let mut items = Vec::new();
    while let Some(item) = stream.try_next().await? {
        if items.len() == limit {
            return Ok((items, true));
        }
        items.push(item);
    }
    Ok((items, false))
}

async fn take_items(
    stream: LwsStream<lws_client::ContainedResource>,
    args: &Args,
) -> Result<Value> {
    let (items, truncated) = take(stream, limit(args)?).await?;
    Ok(json!({"items": results::items(&items), "truncated": truncated}))
}

/// The adapter's state: the client every operation uses.
pub(crate) struct State {
    client: Client,
}

impl State {
    /// Before the first `configure`, a client with no authenticator.
    pub(crate) fn new() -> Self {
        Self {
            client: Client::new(),
        }
    }

    /// Runs one operation of [`OPERATIONS`].
    pub(crate) async fn run(&mut self, op: &str, args: &Args) -> Result<Value> {
        let c = &self.client;
        match op {
            "configure" => {
                let (client, result) = configure(args).await?;
                self.client = client;
                Ok(result)
            }
            "discover_storage" => Ok(results::storage(
                &c.discover_storage(required_str(args, "url")?).await?,
            )),
            "head" => Ok(results::metadata(
                &c.head(required_str(args, "url")?).await?,
            )),
            "read" => read(c, args).await,
            "list_container" => {
                take_items(c.list_container(required_str(args, "url")?), args).await
            }
            "create" => create(c, args).await,
            "create_container" => {
                let mut request = c.create_container(required_str(args, "parent")?);
                if let Some(slug) = optional_str(args, "slug")? {
                    request = request.slug(slug);
                }
                Ok(results::created(&request.await?))
            }
            "update" => update(c, args).await,
            "patch" => {
                let url = required_str(args, "url")?;
                let patch = args::patch(args.get("patch"))?;
                let mut request = c.patch(url, &patch);
                if let Some(etag) = optional_str(args, "ifMatch")? {
                    request = request.if_match(etag);
                }
                Ok(results::update(&request.await?))
            }
            "delete" => {
                let mut request = c.delete(required_str(args, "url")?);
                if let Some(etag) = optional_str(args, "ifMatch")? {
                    request = request.if_match(etag);
                }
                if optional_bool(args, "recursive")? == Some(true) {
                    request = request.recursive(true);
                }
                request.await?;
                Ok(json!({}))
            }
            "read_linkset" => {
                let doc = c.read_linkset(required_str(args, "url")?).await?;
                Ok(Object::new()
                    .set("url", results::url(&doc.url))
                    .opt("etag", doc.etag.clone())
                    .set("linkset", doc.linkset.to_json())
                    .set("allow", doc.allow.clone())
                    .set("acceptPatch", doc.accept_patch.clone())
                    .into())
            }
            "update_linkset" => {
                let url = required_str(args, "linksetUrl")?;
                let linkset = args::document("linkset", required_object(args, "linkset")?, |v| {
                    Linkset::from_json(&v)
                })?;
                let mut request = c.update_linkset(url, &linkset);
                if let Some(etag) = optional_str(args, "ifMatch")? {
                    request = request.if_match(etag);
                }
                Ok(results::update(&request.await?))
            }
            "patch_linkset" => {
                let url = required_str(args, "linksetUrl")?;
                let patch = args::patch(args.get("patch"))?;
                let mut request = c.patch_linkset(url, &patch);
                if let Some(etag) = optional_str(args, "ifMatch")? {
                    request = request.if_match(etag);
                }
                Ok(results::update(&request.await?))
            }
            "move" => {
                let url = required_str(args, "url")?;
                let destination = required_str(args, "destination")?;
                let mut request = c.move_resource(url, destination);
                if let Some(etag) = optional_str(args, "ifMatch")? {
                    request = request.if_match(etag);
                }
                Ok(results::moved(&request.await?))
            }
            "subscribe" => {
                let service = required_str(args, "serviceUrl")?;
                let topics = args::urls("topics", required_array(args, "topics")?)?;
                let inbox = args::url("inbox", required_str(args, "inbox")?)?;
                let mut request = WebhookSubscriptionRequest::new(topics, inbox);
                if let Some(expires) = optional_str(args, "expires")? {
                    request = request.expires_raw(expires);
                }
                Ok(results::subscription(
                    &c.subscribe(service, &request).await?,
                ))
            }
            "list_subscriptions" => {
                take_items(
                    c.list_subscriptions(required_str(args, "serviceUrl")?),
                    args,
                )
                .await
            }
            "get_subscription" => Ok(results::subscription(
                &c.get_subscription(required_str(args, "url")?).await?,
            )),
            "unsubscribe" => {
                c.unsubscribe(required_str(args, "url")?).await?;
                Ok(json!({}))
            }
            "verify_notification" => verify_notification(c, args).await,
            "request_access" => {
                let service = required_str(args, "serviceUrl")?;
                let request = args::document(
                    "request",
                    required_object(args, "request")?,
                    AccessRequest::from_json,
                )?;
                let location = c.request_access(service, &request).await?;
                Ok(json!({"location": results::url(&location)}))
            }
            "get_access_request" => Ok(
                json!({"document": c.get_access_request(required_str(args, "url")?).await?.to_json()}),
            ),
            "list_access_requests" => {
                take_items(
                    c.list_access_requests(required_str(args, "serviceUrl")?),
                    args,
                )
                .await
            }
            "cancel_access_request" => {
                c.cancel_access_request(required_str(args, "url")?).await?;
                Ok(json!({}))
            }
            "grant_access" => {
                let service = required_str(args, "serviceUrl")?;
                let grant = args::document(
                    "grant",
                    required_object(args, "grant")?,
                    AccessGrant::from_json,
                )?;
                let location = c.grant_access(service, &grant).await?;
                Ok(json!({"location": results::url(&location)}))
            }
            "get_access_grant" => Ok(
                json!({"document": c.get_access_grant(required_str(args, "url")?).await?.to_json()}),
            ),
            "list_access_grants" => {
                take_items(
                    c.list_access_grants(required_str(args, "serviceUrl")?),
                    args,
                )
                .await
            }
            "revoke_access_grant" => {
                c.revoke_access_grant(required_str(args, "url")?).await?;
                Ok(json!({}))
            }
            "list_types" => {
                let stream = c.list_types(required_str(args, "serviceUrl")?);
                let (types, truncated) = take(stream, limit(args)?).await?;
                Ok(json!({"types": types, "truncated": truncated}))
            }
            // Every page of the results, as the library's `search_all` follows them.
            "search" => {
                let service = required_str(args, "serviceUrl")?;
                let query = args::query(required_object(args, "query")?)?;
                take_items(c.search_all(service, &query), args).await
            }
            "shutdown" => Ok(json!({})),
            other => Err(Failure::unsupported(format!("unknown operation '{other}'"))),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// configure

/// A private JWK as the library's signing key. A key the library does not import is
/// `invalidArguments`.
fn import_key(jwk: &Map<String, Value>) -> Result<SigningKey> {
    args::document("privateJwk", jwk, |v| {
        SigningKey::from_jwk(&Jwk::from_json(&v)?)
    })
}

/// Builds the client every later operation uses (PROTOCOL.md section 5.1).
async fn configure(args: &Args) -> Result<(Client, Value)> {
    let none = Map::from_iter([("type".to_owned(), Value::from("none"))]);
    let auth = match args.get("auth") {
        None | Some(Value::Null) => &none,
        Some(Value::Object(auth)) => auth,
        Some(_) => return Err(Failure::invalid("argument 'auth' must be an object")),
    };
    // An authorization server on plain http only for testing (a local session, the mock
    // server); it applies to token exchange only.
    let allow_insecure_http = std::env::var("LWS_DRIVER_INSECURE_HTTP").is_ok_and(|v| v == "1");
    let with_options = |builder: TokenExchangeAuthenticatorBuilder| {
        builder.allow_insecure_http(allow_insecure_http).build()
    };
    let mut result = Object::new();
    let mut builder = Client::builder();
    match required_str(auth, "type")? {
        "none" => {}
        "bearer" => {
            let authenticator = BearerTokenAuthenticator::new(required_str(auth, "token")?);
            builder = builder.authenticator(authenticator);
        }
        "openid" => {
            let credentials = OpenIdCredentials::new(required_str(auth, "idToken")?);
            builder = builder.authenticator(with_options(TokenExchangeAuthenticator::builder(
                credentials,
            )));
        }
        "saml" => {
            let credentials = SamlCredentials::new(required_str(auth, "assertion")?);
            builder = builder.authenticator(with_options(TokenExchangeAuthenticator::builder(
                credentials,
            )));
        }
        "cid" => {
            let agent = required_str(auth, "agent")?;
            let jwk = required_object(auth, "privateJwk")?;
            let kid = match optional_str(auth, "kid")? {
                Some(kid) => kid,
                None => jwk.get("kid").and_then(Value::as_str).ok_or_else(|| {
                    Failure::invalid("cid needs 'kid', or a 'kid' in the private JWK")
                })?,
            };
            let key = import_key(jwk)?;
            let credentials = SelfSignedCredentials::for_agent(agent, key, kid);
            result = result.set("agent", agent);
            builder = builder.authenticator(with_options(TokenExchangeAuthenticator::builder(
                credentials,
            )));
        }
        other => {
            return Err(Failure::unsupported(format!(
                "auth type '{other}' is not supported"
            )));
        }
    }
    if let Some(user_agent) = optional_str(args, "userAgent")? {
        builder = builder.user_agent(user_agent);
    }
    if let Some(seconds) = optional_positive(args, "timeoutSeconds")? {
        builder = builder.timeout(Duration::from_secs(seconds));
    }
    Ok((builder.build()?, result.into()))
}

// ---------------------------------------------------------------------------------------------
// Reading and writing

async fn read(c: &Client, args: &Args) -> Result<Value> {
    let mut request = c.read(required_str(args, "url")?);
    if let Some(accept) = optional_str(args, "accept")? {
        request = request.accept(accept);
    }
    match (
        optional_index(args, "rangeStart")?,
        optional_index(args, "rangeEnd")?,
    ) {
        (Some(start), end) => request = request.range(start, end),
        (None, Some(_)) => return Err(Failure::invalid("rangeEnd needs rangeStart")),
        (None, None) => {}
    }
    if let Some(etag) = optional_str(args, "ifNoneMatch")? {
        request = request.if_none_match(etag);
    }
    let resource = request.await?;
    Ok(Object::new()
        .set("metadata", results::metadata(&resource.metadata))
        .set("notModified", resource.not_modified)
        .opt("contentRange", resource.metadata.content_range())
        .set(
            "body",
            results::body(&resource.body, resource.metadata.content_type.as_deref()),
        )
        .into())
}

/// The optional `links` argument (PROTOCOL.md section 4).
fn links(args: &Args) -> Result<Option<Vec<Link>>> {
    let Some(values) = optional_array(args, "links")? else {
        return Ok(None);
    };
    let mut links = Vec::new();
    for link in values {
        let (Some(href), Some(rel)) = (
            link.get("href").and_then(Value::as_str),
            link.get("rel").and_then(Value::as_str),
        ) else {
            return Err(Failure::invalid(
                "argument 'links' must be a list of {\"href\", \"rel\"} objects",
            ));
        };
        links.push(Link::new(args::url("links", href)?, rel));
    }
    Ok(Some(links))
}

async fn create(c: &Client, args: &Args) -> Result<Value> {
    let container = required_str(args, "container")?;
    let (bytes, content_type) = args::body(args.get("body"), optional_str(args, "contentType")?)?;
    let mut request = c.create(container, bytes, &content_type);
    if let Some(slug) = optional_str(args, "slug")? {
        request = request.slug(slug);
    }
    if let Some(types) = optional_array(args, "types")? {
        for type_iri in args::strings("types", types)? {
            request = request.resource_type(type_iri);
        }
    }
    for link in links(args)?.unwrap_or_default() {
        request = request.link(link);
    }
    Ok(results::created(&request.await?))
}

async fn update(c: &Client, args: &Args) -> Result<Value> {
    let url = required_str(args, "url")?;
    let body = match args.get("body") {
        None | Some(Value::Null) => return Err(Failure::invalid("missing argument 'body'")),
        body => body,
    };
    let (bytes, content_type) = args::body(body, optional_str(args, "contentType")?)?;
    let mut request = c.update(url, bytes, &content_type);
    if let Some(etag) = optional_str(args, "ifMatch")? {
        request = request.if_match(etag);
    }
    if let Some(etag) = optional_str(args, "ifNoneMatch")? {
        request = request.if_none_match(etag);
    }
    if let Some(links) = links(args)? {
        // The combined update: the links go in Link headers of the PUT, which replace the
        // resource's linkset with them (Prefer: set-linkset).
        for link in links {
            request = request.link(link);
        }
        request = request.set_linkset(true);
    }
    Ok(results::update(&request.await?))
}

// ---------------------------------------------------------------------------------------------
// Notifications

/// Verifies a delivery with the library's `WebhookVerifier`, which fetches the storage
/// description through the configured client (PROTOCOL.md section 5.2).
async fn verify_notification(c: &Client, args: &Args) -> Result<Value> {
    let fields = required_object(args, "headers")?;
    let method = required_str(args, "method")?;
    let inbox = args::url("url", required_str(args, "url")?)?;
    let body = args::base64("bodyBase64", required_str(args, "bodyBase64")?)?;
    let trusted = optional_array(args, "trustedStorages")?
        .map(|t| args::urls("trustedStorages", t))
        .transpose()?;
    let mut headers = HeaderMap::new();
    for (name, values) in fields {
        let header = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Failure::invalid(format!("invalid header name {name:?}")))?;
        let values = match values {
            Value::String(v) => vec![v.as_str()],
            Value::Array(vs) => args::strings("headers", vs)?,
            _ => {
                return Err(Failure::invalid(format!(
                    "header '{name}' must have a list of values"
                )));
            }
        };
        for value in values {
            let value = HeaderValue::from_bytes(value.as_bytes())
                .map_err(|_| Failure::invalid(format!("invalid value of header '{name}'")))?;
            headers.append(header.clone(), value);
        }
    }
    let mut verifier = WebhookVerifier::builder().client(c.clone());
    if let Some(trusted) = trusted {
        verifier = verifier.trusted_storages(trusted);
    }
    let verified = verifier
        .build()
        .verify(method, &inbox, &headers, &body)
        .await?;
    let activities: Vec<Value> = verified
        .notification
        .activities
        .iter()
        .map(|a| {
            Object::new()
                .opt("id", Some(a.id.clone()).filter(|id| !id.is_empty()))
                .set("types", a.types.clone())
                .set("object", a.object.id.clone())
                .set("objectTypes", a.object.types.clone())
                .into()
        })
        .collect();
    Ok(json!({
        "storage": results::url(&verified.storage),
        "keyid": verified.key_id,
        "activities": activities,
        "raw": verified.notification.raw,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_announced_operation_is_dispatched() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let mut state = State::new();
        for op in OPERATIONS {
            // With no arguments every operation either succeeds or fails on its arguments;
            // none is unknown.
            let outcome = runtime.block_on(state.run(op, &Args::new()));
            if let Err(Failure::Adapter { kind, message }) = &outcome {
                assert_ne!(*kind, "unsupported", "{op}: {message}");
            }
        }
    }
}
