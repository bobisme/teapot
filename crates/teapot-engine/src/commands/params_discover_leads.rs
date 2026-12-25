//! The leads of `params discover` (bn-1m2s, M6.5, notes/m6-5-layout.md).
//!
//! Each name a run found (isolated alone and confirmed) becomes one lead of
//! rule `core::leads::params::DISCOVERED`, through the shared lead writer
//! ([`crate::leads::Leads::raise_discovered_async`]) and the inventory's
//! own identities. No table is added: a lead holds the endpoint, the point,
//! the evidence flows and the detail, and `params list` reads the leads.
//!
//! # The identity
//!
//! - **Endpoint shape key.** The key of the request that carried the name:
//!   the reference request with that one name added, read by
//!   `teapot_core::shape::analyze` as the site map's follower reads a flow.
//!   Names of the query, a form or a JSON body are in the key, so this is
//!   the key traffic that carries the name gets: the follower folds such a
//!   flow into the same node, and `params list` finds the discovery on the
//!   row that traffic makes. A header or a cookie is not in the key: it is
//!   the reference's.
//!
//!   bn-gcg6: a name discovered on this endpoint before (the same host, port,
//!   method and path template) that the reference carries is left out of the
//!   key ([`without_known`]). So a run from a request that carries `trace`,
//!   found by an earlier run, gives `debug` the key that the run from the
//!   request without it gave, and `debug` stays one lead. This knows only what
//!   was discovered first: when `trace` is discovered after `debug` was found
//!   beside it, a run from a request without it makes a second lead.
//! - **Point.** `core::points::PointId` of the location and the name (a
//!   header's lower case, a JSON member as `$.name`): the id the edit
//!   language and the scanner use for the same place.
//! - **Merge key.** The store's: rule, shape key and point id. The same name
//!   found again (a repeated run, or another flow of the endpoint) is the
//!   same lead; only its evidence changes ([`crate::leads`]).
//!
//! # Fail closed
//!
//! One rule: a lead is raised only when `shape::analyze` read the whole
//! request (nothing truncated, whatever the limit that cut it: the path,
//! the key names, the parameters, a body over `shape::MAX_BODY`, JSON that
//! is too deep or names a key twice, an ambiguous separator) and the added
//! name is in its expected slot of that analysis, exactly when its class is
//! part of the shape (a query, form or JSON name, a cookie, a header the
//! inventory lists). Otherwise the key would stand for a shape that is not
//! the request's, and two different proven inputs could merge into one
//! lead. A header the inventory does not list is not part of the shape: the
//! key does not depend on it, so a missing name cannot merge two shapes,
//! and the point id (`p1:header:x-debug`) keeps two such names apart. No
//! raw name stands in for a name that should be there.
//!
//! A name that the lead rules would change (a secret the redactor finds in
//! it) raises no lead either. Each such name stays in the job's result,
//! marked with `not_raised` (`shape-incomplete`, `text-changed`, `lead-cap`,
//! `write-failed`), and is counted in `leads_not_raised`. Nothing here
//! sends.
//!
//! # Evidence
//!
//! Flow IDs and words only: the reference flow, the controls' flows, the
//! flow that sent the name alone and the flow that confirmed it, the job,
//! the class and the outcome (`found`). Never a body, a header value, the
//! marker or any text of an answer.

use std::borrow::Cow;

use asupersync::Cx;
use serde_json::json;
use teapot_api::commands::params_discover::{LEAD_RULE, MAX_LEADS_RAISED, not_raised};
use teapot_api::registry::CommandLine;
use teapot_core::decode::decode_body;
use teapot_core::edit::{ApplyOptions, Edit, EditList, JsonPath, Segment};
use teapot_core::findings::{LeadSource, PointRef};
use teapot_core::flow::FlowId;
use teapot_core::leads::params as kinds;
use teapot_core::points::{Address, PointId};
use teapot_core::shape::{self, INTERESTING_HEADERS, Input, Location};
use teapot_store::findings::{MAX_ENDPOINT_TEXT, MAX_JSON, MAX_TITLE};
use teapot_store::leads::NewLead;
use teapot_store::param_discoveries::names_at;
use time::OffsetDateTime;

use crate::engine::EngineCtx;
use crate::findings::clean::Cleaner;
use crate::params_discover::probe::{self, Slot};
use crate::params_discover::{ClassPlan, FoundName, RunOutcome, Target, build};
use crate::replay::Message;

/// Longest name kept in a lead's point.
const MAX_POINT_NAME: usize = 256;

/// What a run's leads came to.
#[derive(Debug, Default)]
pub(super) struct Raised {
    /// The lead of each name found, in the order of `RunOutcome::found`;
    /// `None` when no lead was raised for it.
    pub leads: Vec<Option<u64>>,
    /// Why each name found has no lead (`not_raised`), `None` when it has
    /// one; in the same order.
    pub why: Vec<Option<&'static str>>,
    /// Names found whose lead was not raised.
    pub dropped: u64,
    /// Why the write failed, when it did (the names stay found; the run
    /// says its leads are missing).
    pub failed: Option<String>,
}

/// The location a class's slot writes to.
const fn location_of(slot: Slot) -> Location {
    match slot {
        Slot::Query => Location::Query,
        Slot::Form => Location::Form,
        Slot::Json => Location::Json,
        Slot::Header => Location::Header,
        Slot::Cookie => Location::Cookie,
    }
}

/// The point id of `name` in `slot` (module doc, "The identity").
#[must_use]
pub(super) fn point_of(slot: Slot, name: &str) -> PointId {
    let location = location_of(slot);
    match slot {
        Slot::Json => PointId::of(
            location.into(),
            &Address::Json {
                path: JsonPath::new(vec![Segment::Key(name.to_owned())]),
            },
        ),
        _ => PointId::of(
            location.into(),
            &Address::Name {
                name: if slot == Slot::Header {
                    name.to_ascii_lowercase()
                } else {
                    name.to_owned()
                },
                occurrence: 0,
            },
        ),
    }
}

/// A header's name as the inventory and the point id write it.
fn lowered(name: &str) -> String {
    name.to_ascii_lowercase()
}

/// Where a found name is, as the inventory and the lead name it.
#[derive(Debug, PartialEq, Eq)]
struct Identity {
    key: String,
    location: Location,
    /// The name the inventory groups it by (`params.name`).
    inventory_name: String,
    point: PointId,
    method: String,
    host: String,
    port: u16,
    template: String,
}

/// The identity of `name` in `slot` on `target` (module doc). `None` when
/// the request with the name cannot be built, or `shape::analyze` did not
/// read all of it, or the name is not in its expected slot of the analysis.
///
/// `known` are the names discovered on the endpoint (module doc, "The
/// identity"). The request with all its names is read whole first, so leaving
/// some out never makes a cut analysis a whole one.
fn identity(
    target: &Target,
    slot: Slot,
    name: &str,
    marker: &str,
    known: &[(String, String)],
) -> Option<Identity> {
    let whole = identity_as_sent(target, slot, name, marker)?;
    match without_known(target, (location_of(slot), name), known)? {
        Cow::Owned(fewer) => identity_as_sent(&fewer, slot, name, marker),
        Cow::Borrowed(_) => Some(whole),
    }
}

/// `target` without the names of `known` it carries, but for `found`: itself
/// when it carries none. `None` when it cannot be read or edited.
fn without_known<'a>(
    target: &'a Target,
    found: (Location, &str),
    known: &[(String, String)],
) -> Option<Cow<'a, Target>> {
    let body = target.body.clone().unwrap_or_default();
    let decoded = decode_body(
        &target.request.headers,
        &body,
        &ApplyOptions::default().decode,
    )
    .ok()?;
    let input = Input::from_request(&target.destination, &target.request, &decoded.data)?;
    let analysis = shape::analyze(&input);
    let mut edits = EditList::new();
    for (location, name) in known {
        let Some(p) = analysis.params.iter().find(|p| {
            p.location.as_str() == location
                && if p.location == Location::Json {
                    p.json_path.as_ref() == Some(&JsonPath::new(vec![Segment::Key(name.clone())]))
                } else {
                    p.name == *name
                }
        }) else {
            continue;
        };
        if (p.location, name.as_str()) == found {
            continue;
        }
        let name = name.clone();
        // Only these are in a key.
        let edit = match p.location {
            Location::Query => Edit::QueryRemove { name },
            Location::Form => Edit::FormRemove { name },
            Location::Json => Edit::JsonRemove {
                path: JsonPath::new(vec![Segment::Key(name)]),
            },
            _ => continue,
        };
        edits.push(edit).ok()?;
    }
    if edits.is_empty() {
        return Some(Cow::Borrowed(target));
    }
    let Message::Request { request, body } = build(target, &edits).ok()? else {
        return None;
    };
    Some(Cow::Owned(Target {
        flow: target.flow,
        request: *request,
        body,
        destination: target.destination.clone(),
        listed: target.listed.clone(),
    }))
}

fn identity_as_sent(target: &Target, slot: Slot, name: &str, marker: &str) -> Option<Identity> {
    let edits = probe::edits(slot, [name], marker)?;
    let Message::Request { request, body } = build(target, &edits).ok()? else {
        return None;
    };
    let wire = body.unwrap_or_default();
    let decoded;
    let bytes: &[u8] = if request.headers.contains(b"content-encoding") {
        let d = decode_body(&request.headers, &wire, &ApplyOptions::default().decode).ok()?;
        if !d.is_complete() {
            return None;
        }
        decoded = d.data;
        &decoded
    } else {
        &wire
    };
    let input = Input::from_request(&target.destination, &request, bytes)?;
    let analysis = shape::analyze(&input);
    if analysis.truncated {
        return None;
    }
    let location = location_of(slot);
    let wanted_json =
        (slot == Slot::Json).then(|| JsonPath::new(vec![Segment::Key(name.to_owned())]));
    // The one condition (module doc): the name is in the analysis exactly
    // when its class is part of the shape. A header the inventory does not
    // list is not: the key does not depend on it, the point id tells it
    // from the others, and its inventory name is its own lower case.
    let in_shape = slot != Slot::Header || INTERESTING_HEADERS.contains(&lowered(name).as_str());
    let param = analysis.params.iter().find(|p| {
        p.location == location
            && wanted_json.as_ref().map_or_else(
                || p.name == name || (slot == Slot::Header && p.name.eq_ignore_ascii_case(name)),
                |path| p.json_path.as_ref() == Some(path),
            )
    });
    let inventory_name = match (in_shape, param) {
        (true, Some(p)) => p.shape_name.clone(),
        (true, None) => return None,
        (false, _) => lowered(name),
    };
    let shape = &analysis.shape;
    Some(Identity {
        key: shape.key().as_str().to_owned(),
        location,
        inventory_name,
        point: point_of(slot, name),
        method: shape.method().to_owned(),
        host: shape.host().to_owned(),
        port: shape.port(),
        template: shape.template().to_owned(),
    })
}

/// What one found name's lead is made from.
struct Source<'a> {
    job: u64,
    at: OffsetDateTime,
    target: &'a Target,
    class: &'a ClassPlan,
    marker: &'a str,
    controls: &'a [FlowId],
    found: &'a FoundName,
    /// `bundled`, `observed`, `script`.
    sources: Vec<String>,
    /// The names discovered on the endpoint before.
    known: &'a [(String, String)],
}

/// The lead of one found name, or the `not_raised` word of why it cannot be
/// raised (module doc, "Fail closed").
fn new_lead(cleaner: &Cleaner, s: &Source<'_>) -> Result<NewLead, &'static str> {
    let name = s
        .class
        .names
        .get(s.found.index)
        .ok_or(not_raised::SHAPE_INCOMPLETE)?;
    let (clean_name, _) = cleaner.text(name, MAX_POINT_NAME);
    if clean_name != *name {
        return Err(not_raised::TEXT_CHANGED);
    }
    let id = identity(s.target, s.class.slot, name, s.marker, s.known)
        .ok_or(not_raised::SHAPE_INCOMPLETE)?;
    let (host, host_cut) = cleaner.text(&id.host, MAX_ENDPOINT_TEXT);
    let (template, template_cut) = cleaner.text(&id.template, MAX_ENDPOINT_TEXT);
    let (inventory_name, _) = cleaner.text(&id.inventory_name, MAX_POINT_NAME);
    if host_cut && host != id.host || template_cut && template != id.template {
        return Err(not_raised::TEXT_CHANGED);
    }
    let location = id.location.as_str();
    let (title, _) = cleaner.text(
        &format!(
            "Discovered {location} parameter {clean_name} on {} {template}",
            id.method
        ),
        MAX_TITLE,
    );
    let probes: Vec<u64> = s.found.flows.iter().map(|f| f.0).collect();
    let detail = json!({
        "job": s.job,
        "outcome": "found",
        "class": s.class.class.as_str(),
        "location": location,
        "name": clean_name,
        "reference_flow": s.target.flow.0,
        "control_flows": s.controls.iter().map(|f| f.0).collect::<Vec<_>>(),
        "probe_flows": probes,
        "sources": s.sources,
    });
    let (detail, _) = cleaner.object(&detail, MAX_JSON);
    let follow_up = s
        .found
        .flows
        .last()
        .map(|f| CommandLine::with_ids("teapot flows show {}", &[f]).to_string());
    let flows: Vec<FlowId> = std::iter::once(s.target.flow)
        .chain(s.controls.iter().copied())
        .chain(s.found.flows.iter().copied())
        .collect();
    Ok(NewLead {
        rule: LEAD_RULE.to_owned(),
        shape_key: id.key,
        host,
        port: id.port,
        method: id.method,
        template,
        point: Some(PointRef {
            id: id.point.as_str().to_owned(),
            point: json!({
                "location": location,
                "name": clean_name,
                "inventory_name": inventory_name,
            }),
        }),
        title: title.replace(['\n', '\r'], " "),
        detail,
        weight: kinds::WEIGHT,
        follow_up,
        source: LeadSource::Cross,
        flows,
        at: s.at,
    })
}

/// What [`raise`] reads.
pub(super) struct Run<'a> {
    pub ctx: &'a EngineCtx,
    pub cx: &'a Cx,
    /// The job's id.
    pub job: u64,
    pub target: &'a Target,
    pub classes: &'a [ClassPlan],
    pub marker: &'a str,
    pub done: &'a RunOutcome,
}

/// The names discovered before on the endpoint of `target`. None when they
/// cannot be read: then a name gets the key of the request as it was sent.
fn known_names(ctx: &EngineCtx, target: &Target) -> Vec<(String, String)> {
    let Some(input) = Input::from_request(&target.destination, &target.request, &[]) else {
        return Vec::new();
    };
    let shape = shape::analyze(&input).shape;
    let read = teapot_store::open::open_read(&ctx.project)
        .map_err(|e| e.to_string())
        .and_then(|conn| {
            let (host, port) = (shape.host(), shape.port());
            names_at(&conn, host, port, shape.method(), shape.template()).map_err(|e| e.to_string())
        });
    read.unwrap_or_else(|error| {
        tracing::warn!(error, "the names discovered before were not read");
        Vec::new()
    })
}

/// Raises the leads of `run.done` (module doc): one for each name found, at
/// most [`MAX_LEADS_RAISED`], through the shared writer. `sources` gives the
/// `bundled`/`observed`/`script` words of a found name.
pub(super) async fn raise(
    run: &Run<'_>,
    sources: &(dyn Fn(&FoundName) -> Vec<String> + Sync),
) -> Raised {
    let Run {
        ctx,
        cx,
        job,
        target,
        classes,
        marker,
        done,
    } = *run;
    let cleaner = Cleaner::standard();
    let at = ctx.clock.now_utc();
    let known = known_names(ctx, target);
    let mut news: Vec<NewLead> = Vec::new();
    // For each name found: its place in `news`, or why it has none.
    let mut slot_of: Vec<Result<usize, &'static str>> = Vec::with_capacity(done.found.len());
    for f in &done.found {
        let made = if news.len() < MAX_LEADS_RAISED {
            new_lead(
                &cleaner,
                &Source {
                    job,
                    at,
                    target,
                    class: &classes[f.class],
                    marker,
                    controls: &done.control_flows,
                    found: f,
                    sources: sources(f),
                    known: &known,
                },
            )
        } else {
            Err(not_raised::LEAD_CAP)
        };
        match made {
            Ok(lead) => {
                slot_of.push(Ok(news.len()));
                news.push(lead);
            }
            Err(why) => slot_of.push(Err(why)),
        }
    }
    let unmade = slot_of.iter().filter(|s| s.is_err()).count() as u64;
    let nothing = |why: &'static str| -> Vec<Option<&'static str>> {
        slot_of
            .iter()
            .map(|s| Some(s.err().unwrap_or(why)))
            .collect()
    };
    if news.is_empty() {
        return Raised {
            leads: vec![None; done.found.len()],
            why: nothing(not_raised::WRITE_FAILED),
            dropped: unmade,
            failed: None,
        };
    }
    let count = news.len() as u64;
    match ctx.leads.raise_discovered_async(cx, news).await {
        Ok(results) => {
            let mut capped = 0_u64;
            let mut why = Vec::with_capacity(slot_of.len());
            let leads = slot_of
                .iter()
                .map(|slot| match slot {
                    Err(w) => {
                        why.push(Some(*w));
                        None
                    }
                    Ok(i) => {
                        let lead = results
                            .get(*i)
                            .copied()
                            .flatten()
                            .and_then(|l| u64::try_from(l.id).ok());
                        if lead.is_none() {
                            capped += 1;
                        }
                        why.push(lead.is_none().then_some(not_raised::LEAD_CAP));
                        lead
                    }
                })
                .collect();
            Raised {
                leads,
                why,
                dropped: unmade + capped,
                failed: None,
            }
        }
        Err(e) => Raised {
            leads: vec![None; done.found.len()],
            why: nothing(not_raised::WRITE_FAILED),
            dropped: unmade + count,
            failed: Some(e.reason().to_owned()),
        },
    }
}

#[cfg(test)]
mod tests;
