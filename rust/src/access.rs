// SPDX-License-Identifier: MIT
//! Access requests and access grants (lws10-access), whose policies follow the LWS ODRL Access
//! Profile (lws10-odrl-profile, an ODRL profile since 15 December 2026): each policy an ODRL
//! `Request` (in a request) or `Agreement` (in a grant) made of [`Permission`]s.

use std::time::SystemTime;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value, json};

use crate::constants::{LWS_CONTEXT, access as c};
use crate::datetime::format_rfc3339;
use crate::error::{Error, Result};
use crate::types::{has_type, string_list};

const ODRL_NS: &str = "http://www.w3.org/ns/odrl/2/";

/// `true` when `types` holds the ODRL term `term` (`Term`, `odrl:Term` or the full ODRL IRI).
fn has_odrl_type(types: &[String], term: &str) -> bool {
    types.iter().any(|t| {
        t == term || t.strip_prefix("odrl:") == Some(term) || t.strip_prefix(ODRL_NS) == Some(term)
    })
}

/// An ODRL constraint (`leftOperand` / `operator` / `rightOperand`), which also models a
/// refinement of an asset collection. A `rightOperand` that is a URI is a node object
/// `{"id": …}`, a plain string an `xsd:string`, and other values value objects
/// `{"@value": …, "type": …}`; it is kept as received.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Constraint {
    /// The constrained operand (`purpose`, `client`, `dateTime`; `format` and `type` in
    /// refinements).
    #[serde(rename = "leftOperand")]
    pub left_operand: String,
    /// The operator (`eq`, `isAnyOf`, `gteq`, `lteq`, …).
    pub operator: String,
    /// The comparison value, as JSON.
    #[serde(rename = "rightOperand")]
    pub right_operand: Value,
}

fn node(uri: impl Into<String>) -> Value {
    json!({ "id": uri.into() })
}

fn date_time(value: impl Into<String>) -> Value {
    json!({ "@value": value.into(), "type": c::XSD_DATE_TIME })
}

impl Constraint {
    /// A constraint from its parts.
    pub fn new(
        left_operand: impl Into<String>,
        operator: impl Into<String>,
        right_operand: impl Into<Value>,
    ) -> Self {
        Self {
            left_operand: left_operand.into(),
            operator: operator.into(),
            right_operand: right_operand.into(),
        }
    }
    fn nodes<I: IntoIterator<Item = S>, S: Into<String>>(uris: I) -> Value {
        Value::Array(uris.into_iter().map(node).collect())
    }
    fn strings<I: IntoIterator<Item = S>, S: Into<String>>(values: I) -> Value {
        Value::Array(
            values
                .into_iter()
                .map(|s| Value::String(s.into()))
                .collect(),
        )
    }
    /// `purpose eq {"id": <uri>}`: the intended use of the access.
    pub fn purpose(uri: impl Into<String>) -> Self {
        Self::new(c::OPERAND_PURPOSE, c::OPERATOR_EQ, node(uri))
    }
    /// `purpose isAnyOf [{"id": <uri>}…]`.
    pub fn purpose_any_of<I: IntoIterator<Item = S>, S: Into<String>>(uris: I) -> Self {
        Self::new(c::OPERAND_PURPOSE, c::OPERATOR_IS_ANY_OF, Self::nodes(uris))
    }
    /// `client eq <client id>`: the client application, by the client identifier in the agent's
    /// credential.
    pub fn client(client_id: impl Into<String>) -> Self {
        Self::new(c::OPERAND_CLIENT, c::OPERATOR_EQ, client_id.into())
    }
    /// A refinement: `format eq <media type>`.
    pub fn format(media_type: impl Into<String>) -> Self {
        Self::new(c::OPERAND_FORMAT, c::OPERATOR_EQ, media_type.into())
    }
    /// A refinement: `format isAnyOf [<media type>…]`.
    pub fn format_any_of<I: IntoIterator<Item = S>, S: Into<String>>(media_types: I) -> Self {
        Self::new(
            c::OPERAND_FORMAT,
            c::OPERATOR_IS_ANY_OF,
            Self::strings(media_types),
        )
    }
    /// A refinement: `type eq {"id": <type uri>}` (a type of a member's `rel="type"` links).
    pub fn resource_type(type_uri: impl Into<String>) -> Self {
        Self::new(c::OPERAND_TYPE, c::OPERATOR_EQ, node(type_uri))
    }
    /// A refinement: `type isAnyOf [{"id": <type uri>}…]`.
    pub fn resource_type_any_of<I: IntoIterator<Item = S>, S: Into<String>>(type_uris: I) -> Self {
        Self::new(
            c::OPERAND_TYPE,
            c::OPERATOR_IS_ANY_OF,
            Self::nodes(type_uris),
        )
    }
    /// `dateTime gteq {"@value": <xsd:dateTime>, "type": "xsd:dateTime"}` (start of the access
    /// window).
    pub fn not_before(date_time_value: impl Into<String>) -> Self {
        Self::new(
            c::OPERAND_DATE_TIME,
            c::OPERATOR_GTEQ,
            date_time(date_time_value),
        )
    }
    /// `dateTime lteq {"@value": <xsd:dateTime>, "type": "xsd:dateTime"}` (end of the access
    /// window).
    pub fn not_after(date_time_value: impl Into<String>) -> Self {
        Self::new(
            c::OPERAND_DATE_TIME,
            c::OPERATOR_LTEQ,
            date_time(date_time_value),
        )
    }
    /// [`not_before`](Self::not_before) from a [`SystemTime`].
    pub fn not_before_time(t: SystemTime) -> Self {
        Self::not_before(format_rfc3339(t))
    }
    /// [`not_after`](Self::not_after) from a [`SystemTime`].
    pub fn not_after_time(t: SystemTime) -> Self {
        Self::not_after(format_rfc3339(t))
    }

    fn from_value(value: &Value) -> Option<Self> {
        let o = value.as_object()?;
        let text = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        Some(Self {
            left_operand: text("leftOperand"),
            operator: text("operator"),
            right_operand: o.get("rightOperand").cloned().unwrap_or(Value::Null),
        })
    }

    fn to_value(&self) -> Value {
        json!({
            "leftOperand": self.left_operand,
            "operator": self.operator,
            "rightOperand": self.right_operand,
        })
    }
}

fn constraints_from(value: Option<&Value>) -> Vec<Constraint> {
    value
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Constraint::from_value).collect())
        .unwrap_or_default()
}

/// What a permission applies to.
#[derive(Debug, Clone, PartialEq)]
pub enum AccessTarget {
    /// One Storage Resource, written as its URI. A container as a single resource does not cover
    /// its members.
    Resource(String),
    /// The asset collection of a container (`{"type": "AssetCollection", "source": …}`): the
    /// container and everything in it that satisfies every refinement.
    Collection {
        /// The container.
        source: String,
        /// Refinements, each with the shape of a [`Constraint`] (`format`, `type`).
        refinements: Vec<Constraint>,
    },
}

impl AccessTarget {
    /// A single Storage Resource.
    pub fn resource(uri: impl Into<String>) -> Self {
        Self::Resource(uri.into())
    }
    /// The asset collection of `container`, narrowed by `refinements`.
    pub fn collection(
        container: impl Into<String>,
        refinements: impl IntoIterator<Item = Constraint>,
    ) -> Self {
        Self::Collection {
            source: container.into(),
            refinements: refinements.into_iter().collect(),
        }
    }
    /// `true` for an asset collection.
    pub fn is_collection(&self) -> bool {
        matches!(self, Self::Collection { .. })
    }
    /// The URI of a single-resource target.
    pub fn resource_uri(&self) -> Option<&str> {
        match self {
            Self::Resource(uri) => Some(uri),
            Self::Collection { .. } => None,
        }
    }
    /// The container of an asset collection.
    pub fn source(&self) -> Option<&str> {
        match self {
            Self::Collection { source, .. } => Some(source),
            Self::Resource(_) => None,
        }
    }
    /// The refinements of an asset collection (none for a single resource).
    pub fn refinements(&self) -> &[Constraint] {
        match self {
            Self::Collection { refinements, .. } => refinements,
            Self::Resource(_) => &[],
        }
    }

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::String(uri) => Some(Self::Resource(uri.clone())),
            Value::Object(o) => {
                let source = o.get("source")?.as_str()?;
                if !has_odrl_type(&string_list(o.get("type")), c::TYPE_ASSET_COLLECTION) {
                    return None;
                }
                Some(Self::Collection {
                    source: source.to_owned(),
                    refinements: constraints_from(o.get("refinement")),
                })
            }
            _ => None,
        }
    }

    fn to_value(&self) -> Value {
        match self {
            Self::Resource(uri) => Value::String(uri.clone()),
            Self::Collection {
                source,
                refinements,
            } => {
                let mut o = Map::new();
                o.insert("type".into(), c::TYPE_ASSET_COLLECTION.into());
                o.insert("source".into(), source.clone().into());
                if !refinements.is_empty() {
                    o.insert(
                        "refinement".into(),
                        Value::Array(refinements.iter().map(Constraint::to_value).collect()),
                    );
                }
                Value::Object(o)
            }
        }
    }
}

/// An ODRL permission: what may be done (`actions`), by whom (`assignee`), granted by whom
/// (`assigner`, REQUIRED in a grant), to what (`targets`), under which `constraints`.
#[derive(Debug, Clone, PartialEq)]
pub struct Permission {
    /// Actions (`read`, `modify`, `create`, `delete`).
    pub actions: Vec<String>,
    /// The agent requesting or receiving access (or [`c::PUBLIC_AGENT`]).
    pub assignee: String,
    /// The party granting access.
    pub assigner: Option<String>,
    /// One or more targets.
    pub targets: Vec<AccessTarget>,
    /// Constraints (all must be satisfied).
    pub constraints: Vec<Constraint>,
    /// Extension members.
    pub extra: Map<String, Value>,
}

const PERMISSION_MEMBERS: [&str; 5] = ["action", "assignee", "assigner", "target", "constraint"];

impl Permission {
    /// Starts a permission for `assignee`.
    pub fn builder(assignee: impl Into<String>) -> PermissionBuilder {
        PermissionBuilder {
            permission: Permission {
                actions: Vec::new(),
                assignee: assignee.into(),
                assigner: None,
                targets: Vec::new(),
                constraints: Vec::new(),
                extra: Map::new(),
            },
        }
    }

    fn from_value(o: &Map<String, Value>) -> Self {
        let targets = match o.get("target") {
            Some(Value::Array(items)) => {
                items.iter().filter_map(AccessTarget::from_value).collect()
            }
            Some(v) => AccessTarget::from_value(v).into_iter().collect(),
            None => Vec::new(),
        };
        Self {
            actions: string_list(o.get("action")),
            assignee: o
                .get("assignee")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            assigner: o.get("assigner").and_then(Value::as_str).map(str::to_owned),
            targets,
            constraints: constraints_from(o.get("constraint")),
            extra: o
                .iter()
                .filter(|(k, _)| !PERMISSION_MEMBERS.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    fn validate(&self, grant: bool) -> Result<()> {
        if self.actions.is_empty() {
            return Err(Error::InvalidInput(
                "a permission needs at least one action".into(),
            ));
        }
        if self.assignee.is_empty() {
            return Err(Error::InvalidInput("a permission needs an assignee".into()));
        }
        if grant && self.assigner.as_deref().is_none_or(str::is_empty) {
            return Err(Error::InvalidInput(
                "a permission of an access grant needs an assigner".into(),
            ));
        }
        if self.targets.is_empty() {
            return Err(Error::InvalidInput(
                "a permission needs at least one target".into(),
            ));
        }
        Ok(())
    }

    fn to_value(&self) -> Value {
        let mut o = self.extra.clone();
        o.insert("action".into(), json!(self.actions));
        if let Some(assigner) = &self.assigner {
            o.insert("assigner".into(), assigner.clone().into());
        }
        o.insert("assignee".into(), self.assignee.clone().into());
        let targets: Vec<Value> = self.targets.iter().map(AccessTarget::to_value).collect();
        o.insert(
            "target".into(),
            if targets.len() == 1 {
                targets.into_iter().next().unwrap_or(Value::Null)
            } else {
                Value::Array(targets)
            },
        );
        if !self.constraints.is_empty() {
            o.insert(
                "constraint".into(),
                Value::Array(self.constraints.iter().map(Constraint::to_value).collect()),
            );
        }
        Value::Object(o)
    }
}

/// Builder for [`Permission`].
#[derive(Debug, Clone)]
pub struct PermissionBuilder {
    permission: Permission,
}

impl PermissionBuilder {
    /// Adds an action.
    #[must_use]
    pub fn action(mut self, action: impl Into<String>) -> Self {
        self.permission.actions.push(action.into());
        self
    }
    /// Adds actions.
    #[must_use]
    pub fn actions<I: IntoIterator<Item = S>, S: Into<String>>(mut self, actions: I) -> Self {
        self.permission
            .actions
            .extend(actions.into_iter().map(Into::into));
        self
    }
    /// Sets the assigner (REQUIRED in a grant).
    #[must_use]
    pub fn assigner(mut self, assigner: impl Into<String>) -> Self {
        self.permission.assigner = Some(assigner.into());
        self
    }
    /// Adds a target.
    #[must_use]
    pub fn target(mut self, target: AccessTarget) -> Self {
        self.permission.targets.push(target);
        self
    }
    /// Adds a single Storage Resource as a target.
    #[must_use]
    pub fn resource(self, uri: impl Into<String>) -> Self {
        self.target(AccessTarget::resource(uri))
    }
    /// Adds the asset collection of `container`, narrowed by `refinements`, as a target.
    #[must_use]
    pub fn collection(
        self,
        container: impl Into<String>,
        refinements: impl IntoIterator<Item = Constraint>,
    ) -> Self {
        self.target(AccessTarget::collection(container, refinements))
    }
    /// Adds a constraint.
    #[must_use]
    pub fn constraint(mut self, constraint: Constraint) -> Self {
        self.permission.constraints.push(constraint);
        self
    }
    /// Validates and builds the permission (at least one action and one target, and an
    /// assignee; a grant's document builder also asks for an assigner).
    pub fn build(self) -> Result<Permission> {
        self.permission.validate(false)?;
        Ok(self.permission)
    }
}

/// An access policy: an ODRL `Request` (in a request) or `Agreement` (in a grant), with the
/// profile's URL and one or more permissions.
#[derive(Debug, Clone, PartialEq)]
pub struct AccessPolicy {
    /// Types (`Request` or `Agreement`; `AccessPolicy` for a policy of the drafts before
    /// 15 December 2026). A document's builder fills in the ODRL type.
    pub types: Vec<String>,
    /// The policy's identifier.
    pub uid: Option<String>,
    /// The ODRL profile ([`c::ODRL_PROFILE`] when built; absent in a policy of the earlier
    /// drafts).
    pub profile: Option<String>,
    /// Permissions.
    pub permissions: Vec<Permission>,
    /// Extension members.
    pub extra: Map<String, Value>,
}

const POLICY_MEMBERS: [&str; 4] = ["type", "uid", "profile", "permission"];
const EARLIER_POLICY_MEMBERS: [&str; 5] = ["type", "action", "assignee", "target", "constraint"];

impl AccessPolicy {
    /// Starts a policy.
    pub fn builder() -> AccessPolicyBuilder {
        AccessPolicyBuilder {
            policy: AccessPolicy {
                types: Vec::new(),
                uid: None,
                profile: None,
                permissions: Vec::new(),
                extra: Map::new(),
            },
        }
    }

    fn from_value(o: &Map<String, Value>) -> Self {
        let types = string_list(o.get("type"));
        if let Some(Value::Array(permissions)) = o.get("permission") {
            return Self {
                types,
                uid: o.get("uid").and_then(Value::as_str).map(str::to_owned),
                profile: o.get("profile").and_then(Value::as_str).map(str::to_owned),
                permissions: permissions
                    .iter()
                    .filter_map(Value::as_object)
                    .map(Permission::from_value)
                    .collect(),
                extra: o
                    .iter()
                    .filter(|(k, _)| !POLICY_MEMBERS.contains(&k.as_str()))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            };
        }
        // The drafts before 15 December 2026: one policy with its own action, assignee, target and
        // constraint; the target's values are read as single resources.
        let targets = o
            .get("target")
            .and_then(Value::as_object)
            .map(|t| {
                string_list(t.get("value"))
                    .into_iter()
                    .map(AccessTarget::Resource)
                    .collect()
            })
            .unwrap_or_default();
        Self {
            types,
            uid: None,
            profile: None,
            permissions: vec![Permission {
                actions: string_list(o.get("action")),
                assignee: o
                    .get("assignee")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                assigner: None,
                targets,
                constraints: constraints_from(o.get("constraint")),
                extra: Map::new(),
            }],
            extra: o
                .iter()
                .filter(|(k, _)| !EARLIER_POLICY_MEMBERS.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    /// The policy's types as written in a request (`grant == false`) or a grant: an `AccessPolicy`
    /// of the earlier drafts, and the other document's ODRL type, give way to the ODRL type, which
    /// is always there.
    fn written_types(&self, grant: bool) -> Vec<String> {
        let (policy_type, other) = if grant {
            (c::TYPE_AGREEMENT, c::TYPE_REQUEST)
        } else {
            (c::TYPE_REQUEST, c::TYPE_AGREEMENT)
        };
        let mut types: Vec<String> = self
            .types
            .iter()
            .filter(|t| {
                !has_type(&[t.as_str()], c::TYPE_ACCESS_POLICY)
                    && !has_odrl_type(std::slice::from_ref(t), other)
            })
            .cloned()
            .collect();
        if !has_odrl_type(&types, policy_type) {
            types.insert(0, policy_type.to_owned());
        }
        types
    }

    fn validate(&self, grant: bool) -> Result<()> {
        if self.permissions.is_empty() {
            return Err(Error::InvalidInput(
                "an access policy needs at least one permission".into(),
            ));
        }
        self.permissions.iter().try_for_each(|p| p.validate(grant))
    }

    fn to_value(&self, grant: bool) -> Value {
        let mut o = self.extra.clone();
        o.insert("type".into(), json!(self.written_types(grant)));
        if let Some(uid) = &self.uid {
            o.insert("uid".into(), uid.clone().into());
        }
        o.insert(
            "profile".into(),
            self.profile.as_deref().unwrap_or(c::ODRL_PROFILE).into(),
        );
        o.insert(
            "permission".into(),
            Value::Array(self.permissions.iter().map(Permission::to_value).collect()),
        );
        Value::Object(o)
    }
}

/// Builder for [`AccessPolicy`].
#[derive(Debug, Clone)]
pub struct AccessPolicyBuilder {
    policy: AccessPolicy,
}

impl AccessPolicyBuilder {
    /// Sets the policy's identifier.
    #[must_use]
    pub fn uid(mut self, uid: impl Into<String>) -> Self {
        self.policy.uid = Some(uid.into());
        self
    }
    /// Adds a type besides the ODRL one the document gives it.
    #[must_use]
    pub fn policy_type(mut self, t: impl Into<String>) -> Self {
        self.policy.types.push(t.into());
        self
    }
    /// Adds a permission.
    #[must_use]
    pub fn permission(mut self, permission: Permission) -> Self {
        self.policy.permissions.push(permission);
        self
    }
    /// Validates and builds the policy (at least one permission).
    pub fn build(self) -> Result<AccessPolicy> {
        self.policy.validate(false)?;
        Ok(self.policy)
    }
}

/// The `@context` of an access document: the LWS context and the ODRL profile's, then any others
/// it had.
fn written_context(context: &Value) -> Value {
    let mut out = vec![
        Value::String(LWS_CONTEXT.into()),
        Value::String(c::ODRL_CONTEXT.into()),
    ];
    let given = match context {
        Value::Array(items) => items.clone(),
        Value::Null => Vec::new(),
        other => vec![other.clone()],
    };
    for v in given {
        if !out.contains(&v) {
            out.push(v);
        }
    }
    Value::Array(out)
}

const DOCUMENT_MEMBERS: [&str; 6] = ["@context", "id", "type", "inbox", "storage", "access"];

macro_rules! access_document {
    ($(#[$doc:meta])* $name:ident, $builder:ident, $type_term:expr, $grant:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq)]
        pub struct $name {
            /// JSON-LD context (the LWS context and the ODRL profile's are always written).
            pub context: Value,
            /// The document's URL, when it has one (as read from a service).
            pub id: Option<String>,
            /// Types.
            pub types: Vec<String>,
            /// Notification inbox for this document.
            pub inbox: Option<String>,
            /// The storage the document is scoped to.
            pub storage: String,
            /// Access policies.
            pub access: Vec<AccessPolicy>,
            /// Extension members.
            pub extra: Map<String, Value>,
        }

        impl $name {
            /// Starts building a document for `storage`.
            pub fn builder(storage: impl Into<String>) -> $builder {
                $builder {
                    doc: $name {
                        context: written_context(&Value::Null),
                        id: None,
                        types: vec![$type_term.to_owned()],
                        inbox: None,
                        storage: storage.into(),
                        access: Vec::new(),
                        extra: Map::new(),
                    },
                }
            }
            /// Parses and validates a document. A policy of the drafts before 15 December 2026
            /// reads as a policy of one permission.
            pub fn from_json(value: Value) -> Result<Self> {
                let Some(o) = value.as_object() else {
                    return Err(Error::Protocol(format!("{} is not a JSON object", $type_term)));
                };
                let types = string_list(o.get("type"));
                if !has_type(&types, $type_term) {
                    return Err(Error::Protocol(format!("document type does not include {}", $type_term)));
                }
                let storage = o
                    .get("storage")
                    .and_then(Value::as_str)
                    .ok_or_else(|| Error::Protocol(format!("{} without a storage", $type_term)))?
                    .to_owned();
                let access: Vec<AccessPolicy> = o
                    .get("access")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_object).map(AccessPolicy::from_value).collect())
                    .unwrap_or_default();
                if access.is_empty() {
                    return Err(Error::Protocol(format!("{} without access policies", $type_term)));
                }
                Ok(Self {
                    context: o.get("@context").cloned().unwrap_or(Value::Null),
                    id: o.get("id").and_then(Value::as_str).map(str::to_owned),
                    types,
                    inbox: o.get("inbox").and_then(Value::as_str).map(str::to_owned),
                    storage,
                    access,
                    extra: o
                        .iter()
                        .filter(|(k, _)| !DOCUMENT_MEMBERS.contains(&k.as_str()))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                })
            }
            /// The JSON form: JSON-LD in the LWS profile with the ODRL profile's context, every
            /// policy in the profile's shape.
            pub fn to_json(&self) -> Value {
                let mut o = self.extra.clone();
                o.insert("@context".into(), written_context(&self.context));
                if let Some(id) = &self.id {
                    o.insert("id".into(), id.clone().into());
                }
                o.insert("type".into(), json!(self.types));
                if let Some(inbox) = &self.inbox {
                    o.insert("inbox".into(), inbox.clone().into());
                }
                o.insert("storage".into(), self.storage.clone().into());
                o.insert(
                    "access".into(),
                    Value::Array(self.access.iter().map(|p| p.to_value($grant)).collect()),
                );
                Value::Object(o)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
                self.to_json().serialize(serializer)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
                Self::from_json(Value::deserialize(deserializer)?).map_err(serde::de::Error::custom)
            }
        }

        #[doc = concat!("Builder for [`", stringify!($name), "`].")]
        #[derive(Debug, Clone)]
        pub struct $builder {
            doc: $name,
        }

        impl $builder {
            /// Sets the notification inbox.
            #[must_use]
            pub fn inbox(mut self, inbox: impl Into<String>) -> Self {
                self.doc.inbox = Some(inbox.into());
                self
            }
            /// Adds an access policy.
            #[must_use]
            pub fn policy(mut self, policy: AccessPolicy) -> Self {
                self.doc.access.push(policy);
                self
            }
            /// Validates and builds the document: a storage, at least one policy, each with at
            /// least one permission (in a grant, each naming its assigner). Every policy gets its
            /// ODRL type and the profile's URL, as written.
            pub fn build(mut self) -> Result<$name> {
                if self.doc.storage.is_empty() {
                    return Err(Error::InvalidInput("storage is required".into()));
                }
                if self.doc.access.is_empty() {
                    return Err(Error::InvalidInput("at least one access policy is required".into()));
                }
                for policy in &mut self.doc.access {
                    policy.validate($grant)?;
                    policy.types = policy.written_types($grant);
                    policy.profile.get_or_insert_with(|| c::ODRL_PROFILE.to_owned());
                }
                Ok(self.doc)
            }
        }
    };
}

access_document!(
    /// A request by an agent for access to resources.
    AccessRequest,
    AccessRequestBuilder,
    c::TYPE_ACCESS_REQUEST,
    false
);
access_document!(
    /// An authorization by a storage controller granting access to resources.
    AccessGrant,
    AccessGrantBuilder,
    c::TYPE_ACCESS_GRANT,
    true
);

/// The target type of the drafts before 15 December 2026 (`{"type": "StorageResource",
/// "value": […]}`), which a policy of those drafts still reads with; targets are now
/// [`AccessTarget`]s.
pub const TARGET_STORAGE_RESOURCE: &str = crate::constants::types::STORAGE_RESOURCE;
