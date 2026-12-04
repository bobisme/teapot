//! Forms: owners, fields, options, and the typed dummy-value plan.

use std::collections::{HashMap, HashSet};

use scraper::{ElementRef, Html, Node};
use url::Url;

use super::links::resolve;
use super::names::Names;
use super::sink::Handle;
use super::{
    Enctype, Field, FieldKind, Form, FormMethod, Forms, Judge, Limits, MAX_TEXT_BYTES,
    PlannedField, RefusalSet, SelectOption, ValueOrigin,
};

/// The descendant text of an element, at most `cap` bytes (cut on a
/// character boundary), and whether it was cut.
pub(super) fn text_of(element: ElementRef<'_>, cap: usize) -> (String, bool) {
    let mut out = String::new();
    for node in element.descendants() {
        if let Node::Text(t) = node.value() {
            let t: &str = t;
            let room = cap - out.len();
            if t.len() > room {
                out.push_str(&t[..t.floor_char_boundary(room)]);
                return (out, true);
            }
            out.push_str(t);
        }
    }
    (out, false)
}

/// WHATWG "strip and collapse ASCII whitespace".
fn collapse(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text
        .split(['\t', '\n', '\x0C', '\r', ' '])
        .filter(|w| !w.is_empty())
    {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

fn input_kind(ty: Option<&str>) -> FieldKind {
    match ty.unwrap_or_default() {
        "search" => FieldKind::Search,
        "email" => FieldKind::Email,
        "url" => FieldKind::Url,
        "tel" => FieldKind::Tel,
        "password" => FieldKind::Password,
        "number" => FieldKind::Number,
        "range" => FieldKind::Range,
        "date" => FieldKind::Date,
        "time" => FieldKind::Time,
        "datetime-local" => FieldKind::DateTimeLocal,
        "month" => FieldKind::Month,
        "week" => FieldKind::Week,
        "color" => FieldKind::Color,
        "checkbox" => FieldKind::Checkbox,
        "radio" => FieldKind::Radio,
        "file" => FieldKind::File,
        "hidden" => FieldKind::Hidden,
        "submit" => FieldKind::Submit,
        "image" => FieldKind::Image,
        "reset" => FieldKind::Reset,
        "button" => FieldKind::Button,
        // `text`, absent, and every unknown type are text (WHATWG).
        _ => FieldKind::Text,
    }
}

/// Disabled by an ancestor `<fieldset disabled>`, unless the control is in
/// that fieldset's first `<legend>`.
fn in_disabled_fieldset(element: ElementRef<'_>) -> bool {
    let mut child = *element;
    for ancestor in element.ancestors() {
        if let Node::Element(e) = ancestor.value()
            && e.name() == "fieldset"
            && e.attr("disabled").is_some()
        {
            let first_legend = ancestor
                .children()
                .find(|c| matches!(c.value(), Node::Element(l) if l.name() == "legend"));
            if first_legend.is_none_or(|l| l.id() != child.id()) {
                return true;
            }
        }
        child = ancestor;
    }
    false
}

fn options(select: ElementRef<'_>, limits: &Limits) -> (Vec<SelectOption>, bool) {
    let mut out = Vec::new();
    for node in select.descendants().skip(1) {
        let Some(option) = ElementRef::wrap(node) else {
            continue;
        };
        if option.value().name() != "option" {
            continue;
        }
        if out.len() == limits.max_options_per_select {
            return (out, true);
        }
        let group_disabled = option.parent().is_some_and(|p| {
            matches!(p.value(), Node::Element(g) if g.name() == "optgroup" && g.attr("disabled").is_some())
        });
        let label = collapse(&text_of(option, MAX_TEXT_BYTES).0);
        out.push(SelectOption {
            value: option
                .value()
                .attr("value")
                .map_or_else(|| label.clone(), str::to_owned),
            label,
            selected: option.value().attr("selected").is_some(),
            disabled: group_disabled || option.value().attr("disabled").is_some(),
        });
    }
    (out, false)
}

fn field(html: &Html, names: &Names, element: ElementRef<'_>, limits: &Limits) -> Field {
    let e = element.value();
    let ty = e.attr("type").map(|t| t.trim().to_ascii_lowercase());
    let kind = match e.name() {
        "select" => FieldKind::Select,
        "textarea" => FieldKind::Textarea,
        "button" => match ty.as_deref() {
            Some("reset") => FieldKind::Reset,
            Some("button") => FieldKind::Button,
            _ => FieldKind::Submit,
        },
        _ => input_kind(ty.as_deref()),
    };
    let value = match kind {
        FieldKind::Textarea => text_of(element, usize::MAX).0,
        FieldKind::Select => String::new(),
        FieldKind::Checkbox | FieldKind::Radio => e.attr("value").unwrap_or("on").to_owned(),
        _ => e.attr("value").unwrap_or_default().to_owned(),
    };
    let (options, options_truncated) = if kind == FieldKind::Select {
        options(element, limits)
    } else {
        (Vec::new(), false)
    };
    let name = if matches!(
        kind,
        FieldKind::Submit | FieldKind::Image | FieldKind::Button
    ) {
        names.of(html, element)
    } else {
        super::names::Name::default()
    };
    Field {
        kind,
        label: name.text,
        label_cut: name.cut,
        label_unresolved: name.unresolved,
        name: e.attr("name").unwrap_or_default().to_owned(),
        value,
        hidden: kind == FieldKind::Hidden,
        required: e.attr("required").is_some(),
        disabled: e.attr("disabled").is_some() || in_disabled_fieldset(element),
        checked: e.attr("checked").is_some(),
        multiple: e.attr("multiple").is_some(),
        min: e.attr("min").map(str::to_owned),
        max: e.attr("max").map(str::to_owned),
        max_length: e.attr("maxlength").and_then(|m| m.trim().parse().ok()),
        options,
        options_truncated,
    }
}

/// Where a form submits (WHATWG: an empty or absent action is the
/// document's URL, otherwise it is resolved against the base URL).
fn action(raw: Option<&str>, url: &Url, base: &Url) -> Option<Url> {
    match raw {
        None | Some("") => resolve(url, ""),
        Some(a) => resolve(base, a),
    }
    .ok()
}

/// Forms past the cap built and judged at a time.
const PAST_CHUNK: usize = 512;

/// A form of the page.
fn build_form(e: &scraper::node::Element, url: &Url, base: &Url) -> Form {
    let method = match e.attr("method").map(|m| m.trim().to_ascii_lowercase()) {
        Some(m) if m == "post" => FormMethod::Post,
        Some(m) if m == "dialog" => FormMethod::Dialog,
        _ => FormMethod::Get,
    };
    let enctype = match e.attr("enctype").map(|m| m.trim().to_ascii_lowercase()) {
        Some(m) if m == "multipart/form-data" => Enctype::Multipart,
        Some(m) if m == "text/plain" => Enctype::TextPlain,
        _ => Enctype::UrlEncoded,
    };
    Form {
        action: action(e.attr("action"), url, base),
        method,
        enctype,
        id: e.attr("id").map(str::to_owned),
        name: e.attr("name").map(str::to_owned),
        fields: Vec::new(),
        fields_truncated: false,
    }
}

/// Every form and its controls: the first [`Limits::max_forms`] are kept;
/// the rest are built and judged [`PAST_CHUNK`] at a time and dropped (a cap
/// limits what is kept, never what is judged, and never what is held), their
/// refusals going straight into a bounded list.
pub(super) fn forms(
    html: &Html,
    url: &Url,
    base: &Url,
    owners: &HashMap<Handle, Handle>,
    limits: &Limits,
    names: &Names,
    judge: Option<&Judge<'_>>,
) -> Forms {
    let mut out = Forms::default();
    let mut index: HashMap<Handle, usize> = HashMap::new();
    let mut by_id: HashMap<&str, usize> = HashMap::new();
    // The forms past the cap: only where they are, built later.
    let mut past: Vec<Handle> = Vec::new();
    let root = html.tree.root();
    let mut count = 0_usize;
    for element in root.descendants().filter_map(ElementRef::wrap) {
        let e = element.value();
        if e.name() != "form" {
            continue;
        }
        index.insert(element.id(), count);
        if let Some(id) = e.attr("id") {
            by_id.entry(id).or_insert(count);
        }
        if count < limits.max_forms {
            out.forms.push(build_form(e, url, base));
        } else {
            past.push(element.id());
        }
        count += 1;
    }
    if count == 0 {
        return out;
    }
    // Each control's owner, once: (owner, control) in document order.
    let mut owned: Vec<(usize, Handle)> = Vec::new();
    for element in root.descendants().filter_map(ElementRef::wrap) {
        if !matches!(
            element.value().name(),
            "input" | "select" | "textarea" | "button"
        ) {
            continue;
        }
        let parent = match (element.value().attr("form"), owners.get(&element.id())) {
            // An explicit owner wins, and names no form when the id is not
            // a form's.
            (Some(id), _) => by_id.get(id).copied(),
            (None, Some(form)) => index.get(form).copied(),
            (None, None) => element
                .ancestors()
                .find_map(|a| index.get(&a.id()).copied()),
        };
        if let Some(parent) = parent {
            owned.push((parent, element.id()));
        }
    }
    // Stable: the controls of one form stay in document order.
    owned.sort_by_key(|&(owner, _)| owner);
    let controls_of = |lo: usize, hi: usize| {
        let from = owned.partition_point(|&(owner, _)| owner < lo);
        let to = owned.partition_point(|&(owner, _)| owner < hi);
        &owned[from..to]
    };
    let attach = |form: &mut Form, controls: &[(usize, Handle)], owner: usize| {
        for &(_, id) in controls.iter().filter(|&&(o, _)| o == owner) {
            if form.fields.len() == limits.max_fields_per_form {
                form.fields_truncated = true;
                continue;
            }
            if let Some(element) = html.tree.get(id).and_then(ElementRef::wrap) {
                form.fields.push(field(html, names, element, limits));
            }
        }
    };
    let kept = out.forms.len();
    for at in 0..kept {
        let controls = controls_of(at, at + 1);
        if let Some(form) = out.forms.get_mut(at) {
            attach(form, controls, at);
        }
    }
    if past.is_empty() {
        return out;
    }
    out.truncated = true;
    let mut refused = RefusalSet::default();
    for (n, chunk) in past.chunks(PAST_CHUNK).enumerate() {
        let lo = kept + n * PAST_CHUNK;
        let controls = controls_of(lo, lo + chunk.len());
        for (k, id) in chunk.iter().enumerate() {
            let Some(element) = html.tree.get(*id).and_then(ElementRef::wrap) else {
                continue;
            };
            let mut form = build_form(element.value(), url, base);
            attach(&mut form, controls, lo + k);
            if let Some(judge) = judge {
                for refusal in (judge.form)(&form) {
                    refused.add(&mut out.refusals, &mut out.refusals_cut, refusal);
                }
            }
        }
    }
    out
}

/// A dummy that the type's validation accepts.
fn dummy(field: &Field) -> String {
    let value = match field.kind {
        FieldKind::Email => "teapot@example.com".to_owned(),
        FieldKind::Url => "https://example.com/".to_owned(),
        FieldKind::Tel => "5555550100".to_owned(),
        FieldKind::Password => "Teapot-dummy-1".to_owned(),
        FieldKind::Number => number_dummy(field),
        FieldKind::Range => range_dummy(field),
        FieldKind::Date => min_or(field, "2024-01-01"),
        FieldKind::Time => min_or(field, "12:00"),
        FieldKind::DateTimeLocal => min_or(field, "2024-01-01T12:00"),
        FieldKind::Month => min_or(field, "2024-01"),
        FieldKind::Week => min_or(field, "2024-W01"),
        FieldKind::Color => "#000000".to_owned(),
        _ => "teapot".to_owned(),
    };
    match field.max_length {
        Some(n) if value.chars().count() > n => value.chars().take(n).collect(),
        _ => value,
    }
}

fn min_or(field: &Field, default: &str) -> String {
    field
        .min
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .unwrap_or(default)
        .to_owned()
}

fn finite(raw: Option<&str>) -> Option<f64> {
    raw.and_then(|r| r.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
}

/// `min` when it is a number, else 1, or `max` when that is below 1.
fn number_dummy(field: &Field) -> String {
    if let Some(min) = finite(field.min.as_deref()) {
        return min.to_string();
    }
    match finite(field.max.as_deref()) {
        Some(max) if max < 1.0 => max.to_string(),
        _ => "1".to_owned(),
    }
}

/// A range's default value (WHATWG): the middle of `min` (0) and `max`
/// (100), or `min` when `max` is below it.
fn range_dummy(field: &Field) -> String {
    let min = finite(field.min.as_deref()).unwrap_or(0.0);
    let max = finite(field.max.as_deref()).unwrap_or(100.0);
    if max < min {
        return min.to_string();
    }
    (min + (max - min) / 2.0).to_string()
}

fn chosen_options(field: &Field) -> Vec<&SelectOption> {
    let enabled = field.options.iter().filter(|o| !o.disabled);
    let selected: Vec<&SelectOption> = enabled.clone().filter(|o| o.selected).collect();
    if field.multiple {
        if selected.is_empty() {
            enabled.take(1).collect()
        } else {
            selected
        }
    } else {
        // Several `selected` in a single select: the last one wins.
        selected
            .last()
            .copied()
            .or_else(|| enabled.clone().next())
            .into_iter()
            .collect()
    }
}

pub(super) fn dummy_plan(fields: &[Field]) -> Vec<PlannedField> {
    let mut plan = Vec::new();
    let mut radio_groups: HashSet<&str> = HashSet::new();
    let mut submitter = false;
    let mut push = |name: String, value: String, kind, origin| {
        plan.push(PlannedField {
            name,
            value,
            kind,
            origin,
        });
    };
    for field in fields.iter().filter(|f| !f.disabled) {
        match field.kind {
            FieldKind::Reset | FieldKind::Button | FieldKind::File => {}
            // The first submit button is the one "clicked".
            FieldKind::Submit | FieldKind::Image if submitter => {}
            FieldKind::Submit => {
                submitter = true;
                if !field.name.is_empty() {
                    push(
                        field.name.clone(),
                        field.value.clone(),
                        field.kind,
                        ValueOrigin::Page,
                    );
                }
            }
            FieldKind::Image => {
                submitter = true;
                let prefix = if field.name.is_empty() {
                    String::new()
                } else {
                    format!("{}.", field.name)
                };
                for axis in ["x", "y"] {
                    push(
                        format!("{prefix}{axis}"),
                        "1".to_owned(),
                        field.kind,
                        ValueOrigin::Dummy,
                    );
                }
            }
            _ if field.name.is_empty() => {}
            FieldKind::Hidden | FieldKind::Checkbox => push(
                field.name.clone(),
                field.value.clone(),
                field.kind,
                ValueOrigin::Page,
            ),
            FieldKind::Radio => {
                if radio_groups.insert(&field.name) {
                    let checked = fields.iter().find(|f| {
                        f.kind == FieldKind::Radio
                            && !f.disabled
                            && f.checked
                            && f.name == field.name
                    });
                    let pick = checked.unwrap_or(field);
                    push(
                        field.name.clone(),
                        pick.value.clone(),
                        field.kind,
                        ValueOrigin::Page,
                    );
                }
            }
            FieldKind::Select => {
                for option in chosen_options(field) {
                    push(
                        field.name.clone(),
                        option.value.clone(),
                        field.kind,
                        ValueOrigin::Page,
                    );
                }
            }
            _ => {
                let (value, origin) = if field.value.is_empty() {
                    (dummy(field), ValueOrigin::Dummy)
                } else {
                    (field.value.clone(), ValueOrigin::Page)
                };
                push(field.name.clone(), value, field.kind, origin);
            }
        }
    }
    plan
}
