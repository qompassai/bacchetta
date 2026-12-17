//! The registry core: the accountability layer over the device
//! inventory — who has what, since when, under whose approval.
//! Clean-room from the Snipe-IT domain model (link-review RECORD
//! §8.3): custody events, a lifecycle beside the cert states,
//! model/category rollups with per-category fieldsets, licence
//! seats as assignable child records, kits, and date-driven
//! alerts. The domain facts are Snipe-IT's; every shape here is
//! bacchetta's own.
//!
//! The core is pure: no I/O, no clock. Callers pass timestamps
//! and dates in; persistence lives in `registrystore`. Every
//! state-changing operation takes an `Acceptance` — the stored
//! form of a `gate::decide` Allow verdict — so a custody or
//! lifecycle transition cannot be represented without the
//! approval artefact that authorised it (approver, scope,
//! timestamp, plan hash). That artefact is the EULA-acceptance
//! record of the source model, kept as data.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::approval::sha256;
use crate::curriculum::Date;

/// Bounds, in the inventory store's spirit: the fleet is a
/// household, not a cloud, and every collection says its size.
pub const MAX_CATEGORIES: usize = 256;
pub const MAX_MODELS: usize = 256;
pub const MAX_ASSETS: usize = 1024;
pub const MAX_LICENCES: usize = 256;
pub const MAX_SEATS: usize = 1024;
pub const MAX_KITS: usize = 256;
pub const MAX_EVENTS: usize = 16384;

/// A registry refusal. The codes are part of the tool contract,
/// in the gate's dialect.
#[derive(Debug)]
pub struct RegistryError {
    pub code: &'static str,
    pub message: String,
}

impl RegistryError {
    fn new(code: &'static str, message: String) -> RegistryError {
        RegistryError { code, message }
    }
}

fn err(code: &'static str, message: impl Into<String>) -> RegistryError {
    RegistryError::new(code, message.into())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// How an asset is keyed: by the certificate fingerprint of an
/// enrolled device, or by an estate asset tag for tracked items
/// that carry no certificate (spares, holdings, media).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    CertFingerprint,
    AssetTag,
}

impl KeyKind {
    pub fn parse(raw: &str) -> Option<KeyKind> {
        match raw {
            "cert_fingerprint" => Some(KeyKind::CertFingerprint),
            "asset_tag" => Some(KeyKind::AssetTag),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            KeyKind::CertFingerprint => "cert_fingerprint",
            KeyKind::AssetTag => "asset_tag",
        }
    }
}

/// One field in a category's fieldset schema.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    Date,
    Number,
    Bool,
}

impl FieldKind {
    pub fn parse(raw: &str) -> Option<FieldKind> {
        match raw {
            "text" => Some(FieldKind::Text),
            "date" => Some(FieldKind::Date),
            "number" => Some(FieldKind::Number),
            "bool" => Some(FieldKind::Bool),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            FieldKind::Text => "text",
            FieldKind::Date => "date",
            FieldKind::Number => "number",
            FieldKind::Bool => "bool",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FieldSpec {
    pub name: String,
    pub kind: FieldKind,
    pub required: bool,
}

/// A class of assets, carrying the fieldset schema its assets'
/// free fields are validated against at enrollment.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Category {
    pub id: String,
    pub name: String,
    pub fields: Vec<FieldSpec>,
}

/// A model of asset, rolling up to one category and (optionally)
/// a manufacturer — the layer fleet-wide questions are asked
/// against ("how many X, where") instead of per-asset only.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Model {
    pub id: String,
    pub name: String,
    pub category_id: String,
    pub manufacturer: Option<String>,
}

/// The asset lifecycle, beside — never merged with — the cert
/// and enrollment states: those say whether a device's identity
/// is healthy; this says where the asset stands operationally.
///
/// enroll → Enrolled —(snapshot)→ Ready ⇄(issue/return)→ Issued;
/// Ready ⇄ Maintenance; Enrolled|Ready|Maintenance → Retired.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    Enrolled,
    Ready,
    Issued,
    Maintenance,
    Retired,
}

impl Lifecycle {
    pub fn parse(raw: &str) -> Option<Lifecycle> {
        match raw {
            "enrolled" => Some(Lifecycle::Enrolled),
            "ready" => Some(Lifecycle::Ready),
            "issued" => Some(Lifecycle::Issued),
            "maintenance" => Some(Lifecycle::Maintenance),
            "retired" => Some(Lifecycle::Retired),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Lifecycle::Enrolled => "enrolled",
            Lifecycle::Ready => "ready",
            Lifecycle::Issued => "issued",
            Lifecycle::Maintenance => "maintenance",
            Lifecycle::Retired => "retired",
        }
    }
}

/// One tracked thing: an enrolled device or a tracked item.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Asset {
    pub key: String,
    pub key_kind: KeyKind,
    pub label: String,
    pub model_id: Option<String>,
    pub status: Lifecycle,
    pub location: Option<String>,
    /// Free fields, validated against the model's category
    /// fieldset at enrollment. Empty when the asset has no model.
    pub fields: Map<String, Value>,
    /// Enrollment date (yyyy-mm-dd).
    pub enrolled_on: String,
    pub warranty_until: Option<String>,
    /// For cert-keyed assets: when the keying certificate
    /// expires (yyyy-mm-dd). Drives cert-expiry alerts.
    pub cert_expires_on: Option<String>,
}

/// Who holds an asset: a person, another device, or a location.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HolderKind {
    Person,
    Device,
    Location,
}

impl HolderKind {
    pub fn parse(raw: &str) -> Option<HolderKind> {
        match raw {
            "person" => Some(HolderKind::Person),
            "device" => Some(HolderKind::Device),
            "location" => Some(HolderKind::Location),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            HolderKind::Person => "person",
            HolderKind::Device => "device",
            HolderKind::Location => "location",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Holder {
    pub kind: HolderKind,
    pub id: String,
}

impl Holder {
    /// The canonical rendering used in plans and event details:
    /// `person:alice`, `device:dev-1`, `location:rack-3`.
    pub fn render(&self) -> String {
        format!("{}:{}", self.kind.as_str(), self.id)
    }
}

/// The stored form of a gate Allow: who approved, under what
/// policy the approval arrived, the exact plan it covered, and
/// when the server decided. The plan hash binds the artefact to
/// the plan — an acceptance recorded for one issue cannot be
/// presented as covering another.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Acceptance {
    pub approved_by: String,
    pub note: Option<String>,
    pub verified: bool,
    pub plan: String,
    pub plan_hash: String,
    pub decided_at: String,
}

impl Acceptance {
    pub fn new(
        approved_by: &str,
        note: Option<&str>,
        verified: bool,
        plan: String,
        decided_at: &str,
    ) -> Acceptance {
        let plan_hash = hex(&sha256(plan.as_bytes()));
        Acceptance {
            approved_by: approved_by.to_string(),
            note: note.map(str::to_string),
            verified,
            plan,
            plan_hash,
            decided_at: decided_at.to_string(),
        }
    }
}

/// What happened to a subject. Definition and lifecycle events
/// share one log shape with custody events, so a subject's whole
/// history reads in one place.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Defined,
    Enrolled,
    SnapshotRecorded,
    Issued,
    Returned,
    Transferred,
    MaintenanceStarted,
    MaintenanceEnded,
    Retired,
    SeatAssigned,
    SeatReleased,
    KitIssued,
    KitReturned,
}

impl EventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventKind::Defined => "defined",
            EventKind::Enrolled => "enrolled",
            EventKind::SnapshotRecorded => "snapshot_recorded",
            EventKind::Issued => "issued",
            EventKind::Returned => "returned",
            EventKind::Transferred => "transferred",
            EventKind::MaintenanceStarted => "maintenance_started",
            EventKind::MaintenanceEnded => "maintenance_ended",
            EventKind::Retired => "retired",
            EventKind::SeatAssigned => "seat_assigned",
            EventKind::SeatReleased => "seat_released",
            EventKind::KitIssued => "kit_issued",
            EventKind::KitReturned => "kit_returned",
        }
    }
}

/// One entry in a subject's append-only log. Entries chain:
/// each names the previous entry's hash, and its own hash
/// covers every other field — the cert-history chain pattern,
/// generalised from certificates to every registry subject.
/// A rewritten or reordered history fails `verify_event_chain`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Event {
    /// Per-subject sequence, from 1.
    pub seq: u64,
    /// The asset key, licence id, kit id, category id, or model
    /// id this entry belongs to.
    pub subject: String,
    pub kind: EventKind,
    /// Server-supplied timestamp (ISO 8601, UTC).
    pub at: String,
    /// Kind-specific facts (holder, from/to, plan subject…).
    pub detail: Value,
    /// The approval artefact for gated acts; `None` only where
    /// no act exists to approve (never for a transition).
    pub acceptance: Option<Acceptance>,
    pub prev_hash: String,
    pub hash: String,
}

/// The current custody of one asset. History lives in the event
/// log; this is the standing fact ("who has it now").
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Custody {
    pub asset_key: String,
    pub holder: Holder,
    /// When the current custody began (server timestamp).
    pub since: String,
    /// Expected return date (yyyy-mm-dd), when one was set.
    /// Past-due custody is an alert.
    pub expected_return: Option<String>,
    /// The kit this custody was issued under, when the asset
    /// went out as part of a kit.
    pub via_kit: Option<String>,
    pub acceptance: Acceptance,
}

/// A licence: a named entitlement with a seat count and an
/// optional expiry. Seats are its assignable child records.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Licence {
    pub id: String,
    pub name: String,
    pub vendor: Option<String>,
    pub seat_count: u32,
    pub expires_on: Option<String>,
}

/// One seat of a licence. A seat record materialises at first
/// assignment; the licence's `seat_count` bounds how many can
/// exist. Assignment is a custody act: it carries its
/// acceptance until released.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Seat {
    pub licence_id: String,
    pub seat_id: String,
    pub assigned_to: Option<Holder>,
    /// When the current assignment began (server timestamp).
    pub assigned_on: Option<String>,
    /// The assignment's own expiry (yyyy-mm-dd), when set.
    pub expires_on: Option<String>,
    pub acceptance: Option<Acceptance>,
}

/// A predefined bundle issued and returned as one act.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Kit {
    pub id: String,
    pub name: String,
    pub member_keys: Vec<String>,
}

/// The whole registry state. Persistence (`registrystore`)
/// owns the file; this type owns the rules.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Registry {
    pub categories: Vec<Category>,
    pub models: Vec<Model>,
    pub assets: Vec<Asset>,
    pub licences: Vec<Licence>,
    pub seats: Vec<Seat>,
    pub kits: Vec<Kit>,
    pub custody: Vec<Custody>,
    pub events: Vec<Event>,
}

// ----------------------------------------------------------------
// Plans: the canonical strings an approval covers. The server
// builds the plan for the act it is about to perform, the gate
// approves the call, and the Acceptance stores plan + hash —
// so the artefact in the log names exactly what was approved.
// ----------------------------------------------------------------

pub fn plan_define(kind: &str, id: &str) -> String {
    format!("registry_define|kind={kind}|id={id}")
}

pub fn plan_enroll(key: &str) -> String {
    format!("registry_enroll|asset={key}")
}

pub fn plan_issue_asset(key: &str, holder: &Holder, expected_return: Option<&str>) -> String {
    format!(
        "custody_issue|asset={key}|holder={}|expected={}",
        holder.render(),
        expected_return.unwrap_or("-")
    )
}

pub fn plan_issue_kit(kit: &Kit, holder: &Holder, expected_return: Option<&str>) -> String {
    let mut members = kit.member_keys.clone();
    members.sort();
    format!(
        "custody_issue|kit={}|holder={}|expected={}|members={}",
        kit.id,
        holder.render(),
        expected_return.unwrap_or("-"),
        members.join(",")
    )
}

pub fn plan_assign_seat(licence_id: &str, seat_id: &str, holder: &Holder) -> String {
    format!(
        "custody_issue|seat={licence_id}/{seat_id}|holder={}",
        holder.render()
    )
}

pub fn plan_return_asset(key: &str) -> String {
    format!("custody_return|asset={key}")
}

pub fn plan_return_kit(kit_id: &str) -> String {
    format!("custody_return|kit={kit_id}")
}

pub fn plan_release_seat(licence_id: &str, seat_id: &str) -> String {
    format!("custody_return|seat={licence_id}/{seat_id}")
}

pub fn plan_transfer(key: &str, from: &Holder, to: &Holder) -> String {
    format!(
        "custody_transfer|asset={key}|from={}|to={}",
        from.render(),
        to.render()
    )
}

pub fn plan_lifecycle(key: &str, transition: &str) -> String {
    format!("registry_lifecycle|asset={key}|transition={transition}")
}

// ----------------------------------------------------------------
// Validation helpers
// ----------------------------------------------------------------

fn valid_id(what: &str, id: &str) -> Result<(), RegistryError> {
    if id.is_empty() || id.len() > 128 || id.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(err(
            "id_invalid",
            format!(
                "{what} id {id:?} is empty, over 128 chars, or carries whitespace/control characters"
            ),
        ));
    }
    Ok(())
}

fn valid_key(key: &str, kind: KeyKind) -> Result<(), RegistryError> {
    match kind {
        KeyKind::CertFingerprint => {
            let hex_ok = key.bytes().all(|b| b.is_ascii_hexdigit());
            if !hex_ok || (key.len() != 40 && key.len() != 64) {
                return Err(err(
                    "asset_key_invalid",
                    format!("cert fingerprint key {key:?} must be 40 or 64 hex characters"),
                ));
            }
            Ok(())
        }
        KeyKind::AssetTag => valid_id("asset", key).map_err(|_| {
            err(
                "asset_key_invalid",
                format!("asset tag {key:?} is not a usable key"),
            )
        }),
    }
}

fn valid_date(what: &str, text: &str) -> Result<Date, RegistryError> {
    Date::parse(text).ok_or_else(|| {
        err(
            "date_invalid",
            format!("{what} {text:?} is not a yyyy-mm-dd date"),
        )
    })
}

fn valid_holder(holder: &Holder) -> Result<(), RegistryError> {
    if holder.id.trim().is_empty() {
        return Err(err("holder_invalid", "holder id must be non-empty"));
    }
    Ok(())
}

fn validate_fields(category: &Category, fields: &Map<String, Value>) -> Result<(), RegistryError> {
    for (name, value) in fields {
        let Some(spec) = category.fields.iter().find(|f| &f.name == name) else {
            return Err(err(
                "fieldset_unknown_field",
                format!("category {} declares no field {name:?}", category.id),
            ));
        };
        let ok = match spec.kind {
            FieldKind::Text => value.is_string(),
            FieldKind::Date => value
                .as_str()
                .map(|s| Date::parse(s).is_some())
                .unwrap_or(false),
            FieldKind::Number => value.is_number(),
            FieldKind::Bool => value.is_boolean(),
        };
        if !ok {
            return Err(err(
                "fieldset_kind_mismatch",
                format!(
                    "field {name:?} must be {} for category {}",
                    spec.kind.as_str(),
                    category.id
                ),
            ));
        }
    }
    for spec in &category.fields {
        if spec.required && !fields.contains_key(&spec.name) {
            return Err(err(
                "fieldset_missing_required",
                format!(
                    "category {} requires field {:?} at enrollment",
                    category.id, spec.name
                ),
            ));
        }
    }
    Ok(())
}

// ----------------------------------------------------------------
// The event chain
// ----------------------------------------------------------------

fn event_hash(event: &Event) -> String {
    let canonical = json!({
        "seq": event.seq,
        "subject": event.subject,
        "kind": event.kind.as_str(),
        "at": event.at,
        "detail": event.detail,
        "acceptance": event.acceptance,
        "prev_hash": event.prev_hash,
    });
    hex(&sha256(canonical.to_string().as_bytes()))
}

impl Registry {
    pub fn category(&self, id: &str) -> Option<&Category> {
        self.categories.iter().find(|c| c.id == id)
    }

    pub fn model(&self, id: &str) -> Option<&Model> {
        self.models.iter().find(|m| m.id == id)
    }

    pub fn asset(&self, key: &str) -> Option<&Asset> {
        self.assets.iter().find(|a| a.key == key)
    }

    fn asset_mut(&mut self, key: &str) -> Option<&mut Asset> {
        self.assets.iter_mut().find(|a| a.key == key)
    }

    pub fn licence(&self, id: &str) -> Option<&Licence> {
        self.licences.iter().find(|l| l.id == id)
    }

    pub fn kit(&self, id: &str) -> Option<&Kit> {
        self.kits.iter().find(|k| k.id == id)
    }

    pub fn custody_of(&self, key: &str) -> Option<&Custody> {
        self.custody.iter().find(|c| c.asset_key == key)
    }

    pub fn seat(&self, licence_id: &str, seat_id: &str) -> Option<&Seat> {
        self.seats
            .iter()
            .find(|s| s.licence_id == licence_id && s.seat_id == seat_id)
    }

    pub fn events_for(&self, subject: &str) -> Vec<&Event> {
        self.events
            .iter()
            .filter(|e| e.subject == subject)
            .collect()
    }

    /// Verify one subject's chain: sequence from 1, each
    /// entry's prev_hash the previous entry's hash, and every
    /// hash recomputing over its entry. A rewritten history
    /// fails here.
    pub fn verify_event_chain(&self, subject: &str) -> bool {
        let mut prev_hash = "genesis";
        let chain = self.events.iter().filter(|e| e.subject == subject);
        for (expect_seq, event) in (1_u64..).zip(chain) {
            if event.seq != expect_seq || event.prev_hash != prev_hash {
                return false;
            }
            if event_hash(event) != event.hash {
                return false;
            }
            prev_hash = &event.hash;
        }
        true
    }

    fn append_event(
        &mut self,
        subject: &str,
        kind: EventKind,
        at: &str,
        detail: Value,
        acceptance: Option<Acceptance>,
    ) -> Result<Event, RegistryError> {
        if self.events.len() >= MAX_EVENTS {
            return Err(err(
                "registry_event_bound",
                format!("event bound of {MAX_EVENTS} reached"),
            ));
        }
        let (seq, prev_hash) = match self.events.iter().rev().find(|e| e.subject == subject) {
            Some(last) => (last.seq + 1, last.hash.clone()),
            None => (1, "genesis".to_string()),
        };
        let mut event = Event {
            seq,
            subject: subject.to_string(),
            kind,
            at: at.to_string(),
            detail,
            acceptance,
            prev_hash,
            hash: String::new(),
        };
        event.hash = event_hash(&event);
        self.events.push(event.clone());
        Ok(event)
    }

    // ------------------------------------------------------------
    // Definitions (the registry's vocabulary)
    // ------------------------------------------------------------

    pub fn define_category(
        &mut self,
        category: Category,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        valid_id("category", &category.id)?;
        if self.category(&category.id).is_some() {
            return Err(err(
                "category_id_taken",
                format!("a category with id {} already exists", category.id),
            ));
        }
        if self.categories.len() >= MAX_CATEGORIES {
            return Err(err("registry_full", "category bound reached"));
        }
        let mut seen: Vec<&str> = Vec::with_capacity(category.fields.len());
        for field in &category.fields {
            if field.name.is_empty() || seen.contains(&field.name.as_str()) {
                return Err(err(
                    "fieldset_field_invalid",
                    format!(
                        "category {} has an empty or duplicate field name {:?}",
                        category.id, field.name
                    ),
                ));
            }
            seen.push(field.name.as_str());
        }
        let id = category.id.clone();
        self.categories.push(category);
        self.append_event(
            &id,
            EventKind::Defined,
            at,
            json!({"kind": "category"}),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    pub fn define_model(
        &mut self,
        model: Model,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        valid_id("model", &model.id)?;
        if self.category(&model.category_id).is_none() {
            return Err(err(
                "category_not_found",
                format!("no category with id {}", model.category_id),
            ));
        }
        if self.model(&model.id).is_some() {
            return Err(err(
                "model_id_taken",
                format!("a model with id {} already exists", model.id),
            ));
        }
        if self.models.len() >= MAX_MODELS {
            return Err(err("registry_full", "model bound reached"));
        }
        let id = model.id.clone();
        self.models.push(model);
        self.append_event(
            &id,
            EventKind::Defined,
            at,
            json!({"kind": "model"}),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    pub fn define_licence(
        &mut self,
        licence: Licence,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        valid_id("licence", &licence.id)?;
        if self.licence(&licence.id).is_some() {
            return Err(err(
                "licence_id_taken",
                format!("a licence with id {} already exists", licence.id),
            ));
        }
        if licence.seat_count == 0 || licence.seat_count as usize > MAX_SEATS {
            return Err(err(
                "licence_seat_count_invalid",
                format!(
                    "licence {} seat_count {} is outside 1..={MAX_SEATS}",
                    licence.id, licence.seat_count
                ),
            ));
        }
        if let Some(expires) = &licence.expires_on {
            valid_date("licence expires_on", expires)?;
        }
        if self.licences.len() >= MAX_LICENCES {
            return Err(err("registry_full", "licence bound reached"));
        }
        let id = licence.id.clone();
        self.licences.push(licence);
        self.append_event(
            &id,
            EventKind::Defined,
            at,
            json!({"kind": "licence"}),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    pub fn define_kit(
        &mut self,
        kit: Kit,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        valid_id("kit", &kit.id)?;
        if self.kit(&kit.id).is_some() {
            return Err(err(
                "kit_id_taken",
                format!("a kit with id {} already exists", kit.id),
            ));
        }
        if kit.member_keys.is_empty() {
            return Err(err(
                "kit_members_empty",
                format!("kit {} names no member assets", kit.id),
            ));
        }
        let mut seen: Vec<&str> = Vec::with_capacity(kit.member_keys.len());
        for key in &kit.member_keys {
            if seen.contains(&key.as_str()) {
                return Err(err(
                    "kit_member_duplicate",
                    format!("kit {} names member {key} twice", kit.id),
                ));
            }
            seen.push(key.as_str());
            if self.asset(key).is_none() {
                return Err(err(
                    "asset_not_found",
                    format!("kit {} member {key} is not an enrolled asset", kit.id),
                ));
            }
        }
        if self.kits.len() >= MAX_KITS {
            return Err(err("registry_full", "kit bound reached"));
        }
        let id = kit.id.clone();
        self.kits.push(kit);
        self.append_event(
            &id,
            EventKind::Defined,
            at,
            json!({"kind": "kit"}),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    // ------------------------------------------------------------
    // Enrollment and lifecycle
    // ------------------------------------------------------------

    pub fn enroll_asset(
        &mut self,
        mut asset: Asset,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        valid_key(&asset.key, asset.key_kind)?;
        if self.asset(&asset.key).is_some() {
            return Err(err(
                "asset_key_taken",
                format!("an asset with key {} is already enrolled", asset.key),
            ));
        }
        if self.assets.len() >= MAX_ASSETS {
            return Err(err("registry_full", "asset bound reached"));
        }
        valid_date("enrolled_on", &asset.enrolled_on)?;
        if let Some(warranty) = &asset.warranty_until {
            valid_date("warranty_until", warranty)?;
        }
        if let Some(cert) = &asset.cert_expires_on {
            valid_date("cert_expires_on", cert)?;
        }
        match &asset.model_id {
            Some(model_id) => {
                let model = self.model(model_id).ok_or_else(|| {
                    err("model_not_found", format!("no model with id {model_id}"))
                })?;
                let category = self
                    .category(&model.category_id)
                    .expect("a defined model names an existing category");
                validate_fields(category, &asset.fields)?;
            }
            None => {
                if !asset.fields.is_empty() {
                    return Err(err(
                        "fieldset_no_model",
                        "asset fields can only be validated against a model's category fieldset; enroll with a model or with no fields",
                    ));
                }
            }
        }
        asset.status = Lifecycle::Enrolled;
        let key = asset.key.clone();
        let detail = json!({
            "label": asset.label,
            "model_id": asset.model_id,
            "key_kind": asset.key_kind.as_str(),
        });
        self.assets.push(asset);
        self.append_event(
            &key,
            EventKind::Enrolled,
            at,
            detail,
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    fn require_asset(&self, key: &str) -> Result<&Asset, RegistryError> {
        self.asset(key)
            .ok_or_else(|| err("asset_not_found", format!("no asset with key {key}")))
    }

    fn transition_refused(key: &str, from: Lifecycle, act: &str) -> RegistryError {
        err(
            "lifecycle_transition_refused",
            format!(
                "asset {key} is {}; {act} is not a transition from that state",
                from.as_str()
            ),
        )
    }

    pub fn record_snapshot(
        &mut self,
        key: &str,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        let from = self.require_asset(key)?.status;
        match from {
            Lifecycle::Enrolled | Lifecycle::Ready => {}
            other => return Err(Self::transition_refused(key, other, "snapshot")),
        }
        self.asset_mut(key).expect("asset checked above").status = Lifecycle::Ready;
        self.append_event(
            key,
            EventKind::SnapshotRecorded,
            at,
            json!({}),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    pub fn maintain(
        &mut self,
        key: &str,
        start: bool,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        let from = self.require_asset(key)?.status;
        let (want, to, kind, act) = if start {
            (
                Lifecycle::Ready,
                Lifecycle::Maintenance,
                EventKind::MaintenanceStarted,
                "maintain_start",
            )
        } else {
            (
                Lifecycle::Maintenance,
                Lifecycle::Ready,
                EventKind::MaintenanceEnded,
                "maintain_end",
            )
        };
        if from != want {
            return Err(Self::transition_refused(key, from, act));
        }
        self.asset_mut(key).expect("asset checked above").status = to;
        self.append_event(key, kind, at, json!({}), Some(acceptance.clone()))?;
        Ok(())
    }

    pub fn retire(
        &mut self,
        key: &str,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        let from = self.require_asset(key)?.status;
        match from {
            Lifecycle::Issued => {
                return Err(err(
                    "asset_issued",
                    format!("asset {key} is issued; it must be returned before it can retire"),
                ));
            }
            Lifecycle::Retired => return Err(Self::transition_refused(key, from, "retire")),
            _ => {}
        }
        self.asset_mut(key).expect("asset checked above").status = Lifecycle::Retired;
        self.append_event(
            key,
            EventKind::Retired,
            at,
            json!({}),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    // ------------------------------------------------------------
    // Custody
    // ------------------------------------------------------------

    pub fn issue_asset(
        &mut self,
        key: &str,
        holder: Holder,
        expected_return: Option<&str>,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        valid_holder(&holder)?;
        if let Some(date) = expected_return {
            valid_date("expected_return", date)?;
        }
        let from = self.require_asset(key)?.status;
        match from {
            Lifecycle::Ready => {}
            Lifecycle::Issued => {
                return Err(err(
                    "asset_already_issued",
                    format!("asset {key} is already in custody"),
                ));
            }
            other => {
                return Err(err(
                    "asset_not_ready",
                    format!(
                        "asset {key} is {}; only a ready asset can be issued (snapshot first)",
                        other.as_str()
                    ),
                ));
            }
        }
        self.custody.push(Custody {
            asset_key: key.to_string(),
            holder: holder.clone(),
            since: at.to_string(),
            expected_return: expected_return.map(str::to_string),
            via_kit: None,
            acceptance: acceptance.clone(),
        });
        self.asset_mut(key).expect("asset checked above").status = Lifecycle::Issued;
        self.append_event(
            key,
            EventKind::Issued,
            at,
            json!({
                "holder": holder.render(),
                "expected_return": expected_return,
                "via_kit": Value::Null,
            }),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    pub fn return_asset(
        &mut self,
        key: &str,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        self.require_asset(key)?;
        let Some(index) = self.custody.iter().position(|c| c.asset_key == key) else {
            return Err(err(
                "asset_not_issued",
                format!("asset {key} is not in custody"),
            ));
        };
        let custody = self.custody.remove(index);
        self.asset_mut(key).expect("asset checked above").status = Lifecycle::Ready;
        self.append_event(
            key,
            EventKind::Returned,
            at,
            json!({
                "holder": custody.holder.render(),
                "since": custody.since,
                "via_kit": custody.via_kit,
            }),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    pub fn transfer_asset(
        &mut self,
        key: &str,
        to: Holder,
        new_expected_return: Option<&str>,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        valid_holder(&to)?;
        if let Some(date) = new_expected_return {
            valid_date("expected_return", date)?;
        }
        self.require_asset(key)?;
        let Some(custody) = self.custody.iter_mut().find(|c| c.asset_key == key) else {
            return Err(err(
                "asset_not_issued",
                format!("asset {key} is not in custody"),
            ));
        };
        let from = custody.holder.clone();
        custody.holder = to.clone();
        custody.since = at.to_string();
        if new_expected_return.is_some() {
            custody.expected_return = new_expected_return.map(str::to_string);
        }
        custody.acceptance = acceptance.clone();
        self.append_event(
            key,
            EventKind::Transferred,
            at,
            json!({"from": from.render(), "to": to.render()}),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    /// Issue a whole kit as one act. Every member is validated
    /// before any state changes: a kit with one unready member
    /// issues nothing at all.
    pub fn issue_kit(
        &mut self,
        kit_id: &str,
        holder: Holder,
        expected_return: Option<&str>,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        valid_holder(&holder)?;
        if let Some(date) = expected_return {
            valid_date("expected_return", date)?;
        }
        let kit = self
            .kit(kit_id)
            .ok_or_else(|| err("kit_not_found", format!("no kit with id {kit_id}")))?
            .clone();
        for key in &kit.member_keys {
            let status = self.require_asset(key)?.status;
            if status != Lifecycle::Ready {
                return Err(err(
                    "kit_member_not_ready",
                    format!(
                        "kit {kit_id} member {key} is {}; the whole kit stays in",
                        status.as_str()
                    ),
                ));
            }
        }
        for key in &kit.member_keys {
            self.custody.push(Custody {
                asset_key: key.clone(),
                holder: holder.clone(),
                since: at.to_string(),
                expected_return: expected_return.map(str::to_string),
                via_kit: Some(kit_id.to_string()),
                acceptance: acceptance.clone(),
            });
            self.asset_mut(key).expect("member checked above").status = Lifecycle::Issued;
            self.append_event(
                key,
                EventKind::Issued,
                at,
                json!({
                    "holder": holder.render(),
                    "expected_return": expected_return,
                    "via_kit": kit_id,
                }),
                Some(acceptance.clone()),
            )?;
        }
        self.append_event(
            kit_id,
            EventKind::KitIssued,
            at,
            json!({"holder": holder.render(), "members": kit.member_keys}),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    /// Return a whole kit as one act, with the same
    /// all-or-nothing validation as its issue.
    pub fn return_kit(
        &mut self,
        kit_id: &str,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        let kit = self
            .kit(kit_id)
            .ok_or_else(|| err("kit_not_found", format!("no kit with id {kit_id}")))?
            .clone();
        for key in &kit.member_keys {
            match self.custody_of(key) {
                Some(custody) if custody.via_kit.as_deref() == Some(kit_id) => {}
                _ => {
                    return Err(err(
                        "kit_member_not_issued",
                        format!(
                            "kit {kit_id} member {key} is not in custody under this kit; the whole kit stays out"
                        ),
                    ));
                }
            }
        }
        for key in &kit.member_keys {
            self.return_asset(key, acceptance, at)?;
        }
        self.append_event(
            kit_id,
            EventKind::KitReturned,
            at,
            json!({"members": kit.member_keys}),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    // ------------------------------------------------------------
    // Licence seats
    // ------------------------------------------------------------

    pub fn assign_seat(
        &mut self,
        licence_id: &str,
        seat_id: &str,
        holder: Holder,
        expires_on: Option<&str>,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        valid_id("seat", seat_id)?;
        valid_holder(&holder)?;
        if let Some(date) = expires_on {
            valid_date("seat expires_on", date)?;
        }
        let licence = self
            .licence(licence_id)
            .ok_or_else(|| {
                err(
                    "licence_not_found",
                    format!("no licence with id {licence_id}"),
                )
            })?
            .clone();
        if let Some(seat) = self.seat(licence_id, seat_id) {
            if seat.assigned_to.is_some() {
                return Err(err(
                    "seat_already_assigned",
                    format!("seat {licence_id}/{seat_id} is already assigned"),
                ));
            }
        } else {
            let existing = self
                .seats
                .iter()
                .filter(|s| s.licence_id == licence_id)
                .count();
            if existing >= licence.seat_count as usize {
                return Err(err(
                    "licence_seats_exhausted",
                    format!(
                        "licence {licence_id} has all {} seats in existence",
                        licence.seat_count
                    ),
                ));
            }
            if self.seats.len() >= MAX_SEATS {
                return Err(err("registry_full", "seat bound reached"));
            }
            self.seats.push(Seat {
                licence_id: licence_id.to_string(),
                seat_id: seat_id.to_string(),
                assigned_to: None,
                assigned_on: None,
                expires_on: None,
                acceptance: None,
            });
        }
        let seat = self
            .seats
            .iter_mut()
            .find(|s| s.licence_id == licence_id && s.seat_id == seat_id)
            .expect("seat exists or was just created");
        seat.assigned_to = Some(holder.clone());
        seat.assigned_on = Some(at.to_string());
        seat.expires_on = expires_on.map(str::to_string);
        seat.acceptance = Some(acceptance.clone());
        self.append_event(
            licence_id,
            EventKind::SeatAssigned,
            at,
            json!({"seat_id": seat_id, "holder": holder.render()}),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }

    pub fn release_seat(
        &mut self,
        licence_id: &str,
        seat_id: &str,
        acceptance: &Acceptance,
        at: &str,
    ) -> Result<(), RegistryError> {
        if self.licence(licence_id).is_none() {
            return Err(err(
                "licence_not_found",
                format!("no licence with id {licence_id}"),
            ));
        }
        let Some(seat) = self
            .seats
            .iter_mut()
            .find(|s| s.licence_id == licence_id && s.seat_id == seat_id)
        else {
            return Err(err(
                "seat_not_found",
                format!("no seat {licence_id}/{seat_id}"),
            ));
        };
        let Some(holder) = seat.assigned_to.take() else {
            return Err(err(
                "seat_not_assigned",
                format!("seat {licence_id}/{seat_id} is not assigned"),
            ));
        };
        seat.assigned_on = None;
        seat.expires_on = None;
        seat.acceptance = None;
        self.append_event(
            licence_id,
            EventKind::SeatReleased,
            at,
            json!({"seat_id": seat_id, "holder": holder.render()}),
            Some(acceptance.clone()),
        )?;
        Ok(())
    }
}

// ----------------------------------------------------------------
// Alerts: the date-driven watch over registry dates. Pure in
// (registry, as_of, window) — the curriculum obligations shape:
// a date before as_of is overdue, one inside the window is due
// soon, anything later is silent. Custody is overdue-only: an
// expected return in the future is a plan, not an alert.
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    LicenceExpiry,
    SeatExpiry,
    WarrantyExpiry,
    CertExpiry,
    CustodyOverdue,
}

impl AlertKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AlertKind::LicenceExpiry => "licence_expiry",
            AlertKind::SeatExpiry => "seat_expiry",
            AlertKind::WarrantyExpiry => "warranty_expiry",
            AlertKind::CertExpiry => "cert_expiry",
            AlertKind::CustodyOverdue => "custody_overdue",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertState {
    Overdue,
    DueSoon,
}

impl AlertState {
    pub fn as_str(&self) -> &'static str {
        match self {
            AlertState::Overdue => "overdue",
            AlertState::DueSoon => "due_soon",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Alert {
    pub kind: AlertKind,
    pub subject: String,
    /// The date that drives the alert (yyyy-mm-dd).
    pub date: String,
    pub state: AlertState,
    pub detail: String,
}

fn consider(
    out: &mut Vec<Alert>,
    kind: AlertKind,
    subject: String,
    date_text: &str,
    as_of: Date,
    window_days: i64,
    detail: String,
) {
    let Some(date) = Date::parse(date_text) else {
        return;
    };
    let delta = date.to_days() - as_of.to_days();
    let state = if delta < 0 {
        AlertState::Overdue
    } else if delta <= window_days {
        AlertState::DueSoon
    } else {
        return;
    };
    out.push(Alert {
        kind,
        subject,
        date: date_text.to_string(),
        state,
        detail,
    });
}

pub fn alerts(registry: &Registry, as_of: Date, window_days: i64) -> Vec<Alert> {
    let mut out: Vec<Alert> = Vec::new();
    for licence in &registry.licences {
        if let Some(expires) = &licence.expires_on {
            consider(
                &mut out,
                AlertKind::LicenceExpiry,
                licence.id.clone(),
                expires,
                as_of,
                window_days,
                format!(
                    "licence {} ({}) expires {expires}",
                    licence.id, licence.name
                ),
            );
        }
    }
    for seat in &registry.seats {
        if let Some(holder) = &seat.assigned_to
            && let Some(expires) = &seat.expires_on
        {
            consider(
                &mut out,
                AlertKind::SeatExpiry,
                format!("{}/{}", seat.licence_id, seat.seat_id),
                expires,
                as_of,
                window_days,
                format!(
                    "seat {}/{} assigned to {} expires {expires}",
                    seat.licence_id,
                    seat.seat_id,
                    holder.render()
                ),
            );
        }
    }
    for asset in &registry.assets {
        if asset.status == Lifecycle::Retired {
            continue;
        }
        if let Some(warranty) = &asset.warranty_until {
            consider(
                &mut out,
                AlertKind::WarrantyExpiry,
                asset.key.clone(),
                warranty,
                as_of,
                window_days,
                format!("asset {} warranty runs to {warranty}", asset.key),
            );
        }
        if let Some(cert) = &asset.cert_expires_on {
            consider(
                &mut out,
                AlertKind::CertExpiry,
                asset.key.clone(),
                cert,
                as_of,
                window_days,
                format!("asset {} certificate expires {cert}", asset.key),
            );
        }
    }
    for custody in &registry.custody {
        if let Some(expected) = &custody.expected_return
            && let Some(date) = Date::parse(expected)
            && date.to_days() < as_of.to_days()
        {
            out.push(Alert {
                kind: AlertKind::CustodyOverdue,
                subject: custody.asset_key.clone(),
                date: expected.clone(),
                state: AlertState::Overdue,
                detail: format!(
                    "asset {} held by {} was expected back {expected}",
                    custody.asset_key,
                    custody.holder.render()
                ),
            });
        }
    }
    out.sort_by(|a, b| a.date.cmp(&b.date).then_with(|| a.subject.cmp(&b.subject)));
    out
}

// ----------------------------------------------------------------
// JSON views for the tool surface
// ----------------------------------------------------------------

pub fn asset_json(registry: &Registry, asset: &Asset) -> Value {
    let mut view = serde_json::to_value(asset).expect("asset serializes");
    if let Some(model_id) = &asset.model_id
        && let Some(model) = registry.model(model_id)
    {
        view["model"] = json!({
            "id": model.id,
            "name": model.name,
            "category_id": model.category_id,
            "manufacturer": model.manufacturer,
        });
    }
    view["custody"] = match registry.custody_of(&asset.key) {
        Some(custody) => serde_json::to_value(custody).expect("custody serializes"),
        None => Value::Null,
    };
    view
}

pub fn licence_json(registry: &Registry, licence: &Licence) -> Value {
    let mut view = serde_json::to_value(licence).expect("licence serializes");
    let seats: Vec<Value> = registry
        .seats
        .iter()
        .filter(|s| s.licence_id == licence.id)
        .map(|s| serde_json::to_value(s).expect("seat serializes"))
        .collect();
    let assigned = registry
        .seats
        .iter()
        .filter(|s| s.licence_id == licence.id && s.assigned_to.is_some())
        .count();
    view["seats"] = json!(seats);
    view["seats_assigned"] = json!(assigned);
    view
}

pub fn kit_json(registry: &Registry, kit: &Kit) -> Value {
    let mut view = serde_json::to_value(kit).expect("kit serializes");
    let members: Vec<Value> = kit
        .member_keys
        .iter()
        .map(|key| {
            json!({
                "key": key,
                "status": registry.asset(key).map(|a| a.status.as_str()),
                "holder": registry.custody_of(key).map(|c| c.holder.render()),
            })
        })
        .collect();
    view["members"] = json!(members);
    view
}

pub fn event_json(event: &Event) -> Value {
    serde_json::to_value(event).expect("event serializes")
}

pub fn alert_json(alert: &Alert) -> Value {
    json!({
        "kind": alert.kind.as_str(),
        "subject": alert.subject,
        "date": alert.date,
        "state": alert.state.as_str(),
        "detail": alert.detail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at() -> &'static str {
        "2026-12-16T18:00:00Z"
    }

    fn acceptance(plan: String) -> Acceptance {
        Acceptance::new("operator", None, false, plan, at())
    }

    fn category() -> Category {
        Category {
            id: "device".to_string(),
            name: "Devices".to_string(),
            fields: vec![
                FieldSpec {
                    name: "serial".to_string(),
                    kind: FieldKind::Text,
                    required: true,
                },
                FieldSpec {
                    name: "purchased_on".to_string(),
                    kind: FieldKind::Date,
                    required: false,
                },
            ],
        }
    }

    fn model() -> Model {
        Model {
            id: "pixel-9".to_string(),
            name: "Pixel 9".to_string(),
            category_id: "device".to_string(),
            manufacturer: Some("Google".to_string()),
        }
    }

    fn registry_with_model() -> Registry {
        let mut registry = Registry::default();
        registry
            .define_category(
                category(),
                &acceptance(plan_define("category", "device")),
                at(),
            )
            .expect("define category");
        registry
            .define_model(model(), &acceptance(plan_define("model", "pixel-9")), at())
            .expect("define model");
        registry
    }

    fn fields() -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("serial".to_string(), json!("SN-1"));
        map
    }

    fn asset(key: &str) -> Asset {
        Asset {
            key: key.to_string(),
            key_kind: KeyKind::AssetTag,
            label: format!("Asset {key}"),
            model_id: Some("pixel-9".to_string()),
            status: Lifecycle::Enrolled,
            location: None,
            fields: fields(),
            enrolled_on: "2026-12-01".to_string(),
            warranty_until: None,
            cert_expires_on: None,
        }
    }

    fn bare_asset(key: &str) -> Asset {
        Asset {
            model_id: None,
            fields: Map::new(),
            ..asset(key)
        }
    }

    fn holder(id: &str) -> Holder {
        Holder {
            kind: HolderKind::Person,
            id: id.to_string(),
        }
    }

    fn ready_asset(registry: &mut Registry, key: &str) {
        registry
            .enroll_asset(asset(key), &acceptance(plan_enroll(key)), at())
            .expect("enroll");
        registry
            .record_snapshot(key, &acceptance(plan_lifecycle(key, "snapshot")), at())
            .expect("snapshot");
    }

    #[test]
    fn fieldset_validation_accepts_a_conforming_enrollment() {
        let mut registry = registry_with_model();
        registry
            .enroll_asset(asset("dev-1"), &acceptance(plan_enroll("dev-1")), at())
            .expect("conforming enrollment");
        let enrolled = registry.asset("dev-1").expect("asset stored");
        assert_eq!(enrolled.status, Lifecycle::Enrolled);
        assert_eq!(enrolled.fields["serial"], json!("SN-1"));
    }

    #[test]
    fn enroll_refuses_unknown_field() {
        let mut registry = registry_with_model();
        let mut candidate = asset("dev-1");
        candidate.fields.insert("surprise".to_string(), json!("x"));
        let err = registry
            .enroll_asset(candidate, &acceptance(plan_enroll("dev-1")), at())
            .expect_err("unknown field must refuse");
        assert_eq!(err.code, "fieldset_unknown_field");
        assert!(registry.asset("dev-1").is_none());
    }

    #[test]
    fn enroll_refuses_missing_required_field() {
        let mut registry = registry_with_model();
        let mut candidate = asset("dev-1");
        candidate.fields = Map::new();
        let err = registry
            .enroll_asset(candidate, &acceptance(plan_enroll("dev-1")), at())
            .expect_err("missing required field must refuse");
        assert_eq!(err.code, "fieldset_missing_required");
    }

    #[test]
    fn enroll_refuses_field_kind_mismatch() {
        let mut registry = registry_with_model();
        let mut candidate = asset("dev-1");
        candidate
            .fields
            .insert("purchased_on".to_string(), json!("last tuesday"));
        let err = registry
            .enroll_asset(candidate, &acceptance(plan_enroll("dev-1")), at())
            .expect_err("a non-date in a date field must refuse");
        assert_eq!(err.code, "fieldset_kind_mismatch");
    }

    #[test]
    fn enroll_refuses_duplicate_key() {
        let mut registry = registry_with_model();
        registry
            .enroll_asset(asset("dev-1"), &acceptance(plan_enroll("dev-1")), at())
            .expect("first enroll");
        let err = registry
            .enroll_asset(asset("dev-1"), &acceptance(plan_enroll("dev-1")), at())
            .expect_err("duplicate key must refuse");
        assert_eq!(err.code, "asset_key_taken");
        assert_eq!(registry.assets.len(), 1);
    }

    #[test]
    fn cert_fingerprint_keys_are_shape_checked() {
        let mut registry = registry_with_model();
        let mut short = bare_asset("abcd");
        short.key_kind = KeyKind::CertFingerprint;
        let err = registry
            .enroll_asset(short, &acceptance(plan_enroll("abcd")), at())
            .expect_err("a short fingerprint must refuse");
        assert_eq!(err.code, "asset_key_invalid");

        let fingerprint = "a".repeat(64);
        let mut good = bare_asset(&fingerprint);
        good.key_kind = KeyKind::CertFingerprint;
        registry
            .enroll_asset(good, &acceptance(plan_enroll(&fingerprint)), at())
            .expect("a 64-hex fingerprint enrolls");

        let spaced = bare_asset("tag with spaces");
        let err = registry
            .enroll_asset(spaced, &acceptance(plan_enroll("tag with spaces")), at())
            .expect_err("a whitespace tag must refuse");
        assert_eq!(err.code, "asset_key_invalid");
    }

    #[test]
    fn snapshot_then_issue_return_cycle() {
        let mut registry = registry_with_model();
        ready_asset(&mut registry, "dev-1");
        assert_eq!(
            registry.asset("dev-1").expect("asset").status,
            Lifecycle::Ready
        );
        registry
            .issue_asset(
                "dev-1",
                holder("alice"),
                Some("2027-01-15"),
                &acceptance(plan_issue_asset(
                    "dev-1",
                    &holder("alice"),
                    Some("2027-01-15"),
                )),
                at(),
            )
            .expect("issue");
        assert_eq!(
            registry.asset("dev-1").expect("asset").status,
            Lifecycle::Issued
        );
        let custody = registry.custody_of("dev-1").expect("custody recorded");
        assert_eq!(custody.holder, holder("alice"));
        assert_eq!(custody.expected_return.as_deref(), Some("2027-01-15"));
        registry
            .return_asset("dev-1", &acceptance(plan_return_asset("dev-1")), at())
            .expect("return");
        assert_eq!(
            registry.asset("dev-1").expect("asset").status,
            Lifecycle::Ready
        );
        assert!(registry.custody_of("dev-1").is_none());
        let kinds: Vec<EventKind> = registry
            .events_for("dev-1")
            .iter()
            .map(|e| e.kind)
            .collect();
        assert_eq!(
            kinds,
            [
                EventKind::Enrolled,
                EventKind::SnapshotRecorded,
                EventKind::Issued,
                EventKind::Returned
            ]
        );
    }

    #[test]
    fn issue_refused_until_ready_and_when_already_issued() {
        let mut registry = registry_with_model();
        registry
            .enroll_asset(asset("dev-1"), &acceptance(plan_enroll("dev-1")), at())
            .expect("enroll");
        let err = registry
            .issue_asset(
                "dev-1",
                holder("alice"),
                None,
                &acceptance(plan_issue_asset("dev-1", &holder("alice"), None)),
                at(),
            )
            .expect_err("an enrolled-only asset cannot be issued");
        assert_eq!(err.code, "asset_not_ready");

        registry
            .record_snapshot(
                "dev-1",
                &acceptance(plan_lifecycle("dev-1", "snapshot")),
                at(),
            )
            .expect("snapshot");
        registry
            .issue_asset(
                "dev-1",
                holder("alice"),
                None,
                &acceptance(plan_issue_asset("dev-1", &holder("alice"), None)),
                at(),
            )
            .expect("issue");
        let err = registry
            .issue_asset(
                "dev-1",
                holder("bob"),
                None,
                &acceptance(plan_issue_asset("dev-1", &holder("bob"), None)),
                at(),
            )
            .expect_err("a second issue must refuse");
        assert_eq!(err.code, "asset_already_issued");
        assert_eq!(
            registry.custody_of("dev-1").expect("custody").holder,
            holder("alice")
        );
    }

    #[test]
    fn return_refused_when_not_issued() {
        let mut registry = registry_with_model();
        ready_asset(&mut registry, "dev-1");
        let err = registry
            .return_asset("dev-1", &acceptance(plan_return_asset("dev-1")), at())
            .expect_err("returning an unissued asset must refuse");
        assert_eq!(err.code, "asset_not_issued");
    }

    #[test]
    fn transfer_changes_holder_and_stays_issued() {
        let mut registry = registry_with_model();
        ready_asset(&mut registry, "dev-1");
        registry
            .issue_asset(
                "dev-1",
                holder("alice"),
                None,
                &acceptance(plan_issue_asset("dev-1", &holder("alice"), None)),
                at(),
            )
            .expect("issue");
        registry
            .transfer_asset(
                "dev-1",
                holder("bob"),
                None,
                &acceptance(plan_transfer("dev-1", &holder("alice"), &holder("bob"))),
                at(),
            )
            .expect("transfer");
        assert_eq!(
            registry.asset("dev-1").expect("asset").status,
            Lifecycle::Issued
        );
        assert_eq!(
            registry.custody_of("dev-1").expect("custody").holder,
            holder("bob")
        );
    }

    #[test]
    fn retire_refused_while_issued_and_terminal_after() {
        let mut registry = registry_with_model();
        ready_asset(&mut registry, "dev-1");
        registry
            .issue_asset(
                "dev-1",
                holder("alice"),
                None,
                &acceptance(plan_issue_asset("dev-1", &holder("alice"), None)),
                at(),
            )
            .expect("issue");
        let err = registry
            .retire(
                "dev-1",
                &acceptance(plan_lifecycle("dev-1", "retire")),
                at(),
            )
            .expect_err("an issued asset cannot retire");
        assert_eq!(err.code, "asset_issued");
        registry
            .return_asset("dev-1", &acceptance(plan_return_asset("dev-1")), at())
            .expect("return");
        registry
            .retire(
                "dev-1",
                &acceptance(plan_lifecycle("dev-1", "retire")),
                at(),
            )
            .expect("retire after return");
        assert_eq!(
            registry.asset("dev-1").expect("asset").status,
            Lifecycle::Retired
        );
        let err = registry
            .record_snapshot(
                "dev-1",
                &acceptance(plan_lifecycle("dev-1", "snapshot")),
                at(),
            )
            .expect_err("retired is terminal");
        assert_eq!(err.code, "lifecycle_transition_refused");
    }

    #[test]
    fn maintenance_cycle_and_its_refusals() {
        let mut registry = registry_with_model();
        registry
            .enroll_asset(asset("dev-1"), &acceptance(plan_enroll("dev-1")), at())
            .expect("enroll");
        let err = registry
            .maintain(
                "dev-1",
                true,
                &acceptance(plan_lifecycle("dev-1", "maintain_start")),
                at(),
            )
            .expect_err("maintenance starts from ready, not enrolled");
        assert_eq!(err.code, "lifecycle_transition_refused");
        registry
            .record_snapshot(
                "dev-1",
                &acceptance(plan_lifecycle("dev-1", "snapshot")),
                at(),
            )
            .expect("snapshot");
        registry
            .maintain(
                "dev-1",
                true,
                &acceptance(plan_lifecycle("dev-1", "maintain_start")),
                at(),
            )
            .expect("maintain start");
        let err = registry
            .issue_asset(
                "dev-1",
                holder("alice"),
                None,
                &acceptance(plan_issue_asset("dev-1", &holder("alice"), None)),
                at(),
            )
            .expect_err("an asset in maintenance cannot be issued");
        assert_eq!(err.code, "asset_not_ready");
        registry
            .maintain(
                "dev-1",
                false,
                &acceptance(plan_lifecycle("dev-1", "maintain_end")),
                at(),
            )
            .expect("maintain end");
        assert_eq!(
            registry.asset("dev-1").expect("asset").status,
            Lifecycle::Ready
        );
    }

    fn kit_of(registry: &mut Registry, id: &str, members: &[&str]) {
        registry
            .define_kit(
                Kit {
                    id: id.to_string(),
                    name: format!("Kit {id}"),
                    member_keys: members.iter().map(|m| m.to_string()).collect(),
                },
                &acceptance(plan_define("kit", id)),
                at(),
            )
            .expect("define kit");
    }

    #[test]
    fn kit_issue_is_atomic_when_a_member_is_not_ready() {
        let mut registry = registry_with_model();
        ready_asset(&mut registry, "dev-a");
        registry
            .enroll_asset(asset("dev-b"), &acceptance(plan_enroll("dev-b")), at())
            .expect("enroll b only — never snapshotted");
        kit_of(&mut registry, "kit-1", &["dev-a", "dev-b"]);
        let events_before = registry.events_for("dev-a").len();
        let err = registry
            .issue_kit(
                "kit-1",
                holder("alice"),
                None,
                &acceptance("custody_issue|kit=kit-1".to_string()),
                at(),
            )
            .expect_err("one unready member refuses the whole kit");
        assert_eq!(err.code, "kit_member_not_ready");
        // Adversarial: the ready member must NOT have moved.
        assert_eq!(
            registry.asset("dev-a").expect("asset").status,
            Lifecycle::Ready
        );
        assert!(registry.custody_of("dev-a").is_none());
        assert_eq!(registry.events_for("dev-a").len(), events_before);
    }

    #[test]
    fn kit_issue_and_return_move_every_member_under_one_acceptance() {
        let mut registry = registry_with_model();
        ready_asset(&mut registry, "dev-a");
        ready_asset(&mut registry, "dev-b");
        kit_of(&mut registry, "kit-1", &["dev-a", "dev-b"]);
        let kit = registry.kit("kit-1").expect("kit").clone();
        let issue_acceptance = acceptance(plan_issue_kit(&kit, &holder("alice"), None));
        registry
            .issue_kit("kit-1", holder("alice"), None, &issue_acceptance, at())
            .expect("kit issue");
        for key in ["dev-a", "dev-b"] {
            assert_eq!(
                registry.asset(key).expect("asset").status,
                Lifecycle::Issued
            );
            let custody = registry.custody_of(key).expect("custody");
            assert_eq!(custody.via_kit.as_deref(), Some("kit-1"));
            assert_eq!(custody.acceptance.plan_hash, issue_acceptance.plan_hash);
        }
        registry
            .return_kit("kit-1", &acceptance(plan_return_kit("kit-1")), at())
            .expect("kit return");
        for key in ["dev-a", "dev-b"] {
            assert_eq!(registry.asset(key).expect("asset").status, Lifecycle::Ready);
            assert!(registry.custody_of(key).is_none());
        }
        let kit_kinds: Vec<EventKind> = registry
            .events_for("kit-1")
            .iter()
            .map(|e| e.kind)
            .collect();
        assert_eq!(
            kit_kinds,
            [
                EventKind::Defined,
                EventKind::KitIssued,
                EventKind::KitReturned
            ]
        );
        assert!(registry.verify_event_chain("kit-1"));
        assert!(registry.verify_event_chain("dev-a"));
    }

    #[test]
    fn seats_are_bounded_by_the_licence_and_release_cleanly() {
        let mut registry = Registry::default();
        registry
            .define_licence(
                Licence {
                    id: "lic-1".to_string(),
                    name: "Unity".to_string(),
                    vendor: Some("Unity".to_string()),
                    seat_count: 1,
                    expires_on: None,
                },
                &acceptance(plan_define("licence", "lic-1")),
                at(),
            )
            .expect("define licence");
        registry
            .assign_seat(
                "lic-1",
                "seat-1",
                holder("alice"),
                None,
                &acceptance(plan_assign_seat("lic-1", "seat-1", &holder("alice"))),
                at(),
            )
            .expect("assign the only seat");
        let err = registry
            .assign_seat(
                "lic-1",
                "seat-2",
                holder("bob"),
                None,
                &acceptance(plan_assign_seat("lic-1", "seat-2", &holder("bob"))),
                at(),
            )
            .expect_err("a second seat exceeds the licence");
        assert_eq!(err.code, "licence_seats_exhausted");
        let err = registry
            .assign_seat(
                "lic-1",
                "seat-1",
                holder("bob"),
                None,
                &acceptance(plan_assign_seat("lic-1", "seat-1", &holder("bob"))),
                at(),
            )
            .expect_err("an assigned seat cannot be reassigned");
        assert_eq!(err.code, "seat_already_assigned");
        registry
            .release_seat(
                "lic-1",
                "seat-1",
                &acceptance(plan_release_seat("lic-1", "seat-1")),
                at(),
            )
            .expect("release");
        let err = registry
            .release_seat(
                "lic-1",
                "seat-1",
                &acceptance(plan_release_seat("lic-1", "seat-1")),
                at(),
            )
            .expect_err("a second release must refuse");
        assert_eq!(err.code, "seat_not_assigned");
        registry
            .assign_seat(
                "lic-1",
                "seat-1",
                holder("bob"),
                None,
                &acceptance(plan_assign_seat("lic-1", "seat-1", &holder("bob"))),
                at(),
            )
            .expect("a released seat can be assigned again");
    }

    #[test]
    fn alerts_cover_expiry_kinds_and_overdue_custody() {
        let mut registry = registry_with_model();
        for (id, expires) in [
            ("lic-old", Some("2026-12-01")),
            ("lic-soon", Some("2027-01-10")),
            ("lic-far", Some("2027-06-01")),
        ] {
            registry
                .define_licence(
                    Licence {
                        id: id.to_string(),
                        name: id.to_string(),
                        vendor: None,
                        seat_count: 2,
                        expires_on: expires.map(str::to_string),
                    },
                    &acceptance(plan_define("licence", id)),
                    at(),
                )
                .expect("define licence");
        }
        registry
            .assign_seat(
                "lic-soon",
                "seat-1",
                holder("alice"),
                Some("2026-12-20"),
                &acceptance(plan_assign_seat("lic-soon", "seat-1", &holder("alice"))),
                at(),
            )
            .expect("assign seat with expiry");
        let mut warranted = bare_asset("dev-w");
        warranted.warranty_until = Some("2026-12-31".to_string());
        registry
            .enroll_asset(warranted, &acceptance(plan_enroll("dev-w")), at())
            .expect("enroll warranted");
        let mut certed = bare_asset("dev-c");
        certed.cert_expires_on = Some("2026-11-01".to_string());
        registry
            .enroll_asset(certed, &acceptance(plan_enroll("dev-c")), at())
            .expect("enroll certed");
        ready_asset(&mut registry, "dev-1");
        registry
            .issue_asset(
                "dev-1",
                holder("alice"),
                Some("2026-12-10"),
                &acceptance(plan_issue_asset(
                    "dev-1",
                    &holder("alice"),
                    Some("2026-12-10"),
                )),
                at(),
            )
            .expect("issue with a return date now past");

        let as_of = Date::parse("2026-12-16").expect("date");
        let found = alerts(&registry, as_of, 30);
        let kinds: Vec<(AlertKind, AlertState)> = found.iter().map(|a| (a.kind, a.state)).collect();
        assert_eq!(found.len(), 6, "alerts: {found:?}");
        assert!(kinds.contains(&(AlertKind::LicenceExpiry, AlertState::Overdue)));
        assert!(kinds.contains(&(AlertKind::LicenceExpiry, AlertState::DueSoon)));
        assert!(kinds.contains(&(AlertKind::SeatExpiry, AlertState::DueSoon)));
        assert!(kinds.contains(&(AlertKind::WarrantyExpiry, AlertState::DueSoon)));
        assert!(kinds.contains(&(AlertKind::CertExpiry, AlertState::Overdue)));
        assert!(kinds.contains(&(AlertKind::CustodyOverdue, AlertState::Overdue)));
        assert!(
            !found.iter().any(|a| a.subject == "lic-far"),
            "a far-future expiry stays silent"
        );
    }

    #[test]
    fn event_chain_verifies_and_tampering_breaks_it() {
        let mut registry = registry_with_model();
        ready_asset(&mut registry, "dev-1");
        registry
            .issue_asset(
                "dev-1",
                holder("alice"),
                None,
                &acceptance(plan_issue_asset("dev-1", &holder("alice"), None)),
                at(),
            )
            .expect("issue");
        assert!(registry.verify_event_chain("dev-1"));
        // Adversarial: rewrite a recorded fact and the chain
        // must stop verifying — the log is evidence, not prose.
        let index = registry
            .events
            .iter()
            .position(|e| e.subject == "dev-1" && e.kind == EventKind::Issued)
            .expect("issued event exists");
        registry.events[index].detail = json!({"holder": "person:mallory"});
        assert!(!registry.verify_event_chain("dev-1"));
    }

    #[test]
    fn plan_hash_binds_the_acceptance_to_the_plan() {
        let plan_a = plan_issue_asset("dev-1", &holder("alice"), None);
        let plan_b = plan_issue_asset("dev-1", &holder("bob"), None);
        let first = Acceptance::new("operator", None, false, plan_a.clone(), at());
        let again = Acceptance::new("operator", None, false, plan_a, at());
        let other = Acceptance::new("operator", None, false, plan_b, at());
        assert_eq!(first.plan_hash, again.plan_hash, "same plan, same hash");
        assert_ne!(
            first.plan_hash, other.plan_hash,
            "a different holder is a different plan"
        );
        assert_eq!(first.plan_hash.len(), 64, "sha256 hex");
    }
}
