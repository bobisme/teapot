//! The store read of a findings export: pages of findings, redaction,
//! evidence flows.
//!
//! bn-13yf round 13: the one place an exporter gets a finding's row. Its
//! public accessors return rows redacted as the export is
//! ([`Source::rows`], [`Source::findings`]); the raw read
//! (`rows_unredacted`) is private to this module, so json, sarif and
//! markdown cannot reach a row's text before it is redacted.

#[allow(
    clippy::wildcard_imports,
    reason = "the parent's types and helpers, as before the split"
)]
use super::*;

/// The store read: pages of findings, redaction, evidence flows.
pub struct Source<'a> {
    reader: &'a FlowReader,
    selection: &'a Selection,
    options: &'a Options,
    /// The highest finding id when the export began: a finding recorded
    /// meanwhile is for the next export.
    upper: i64,
}

impl<'a> Source<'a> {
    pub(super) fn new(
        reader: &'a FlowReader,
        selection: &'a Selection,
        options: &'a Options,
    ) -> Result<Self, ExportError> {
        let upper = reader.connection().query_row(
            "SELECT coalesce(max(id), 0) FROM findings",
            [],
            |r| r.get(0),
        )?;
        Ok(Self {
            reader,
            selection,
            options,
            upper,
        })
    }

    /// The selection.
    #[must_use]
    pub const fn selection(&self) -> &Selection {
        self.selection
    }

    /// The options.
    #[must_use]
    pub const fn options(&self) -> &Options {
        self.options
    }

    /// Findings the selection matches, only `severities` when given.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn matched(&self, severities: Option<&[Severity]>) -> Result<u64, ExportError> {
        let mut query = self.selection.query(None, 0);
        if let Some(severities) = severities {
            query.severities = severities;
            query.min_severity = None;
        }
        Ok(findings::count(self.reader.connection(), &query)?)
    }

    /// bn-3m6r: the scans that contributed the exported findings (a
    /// finding's first or last job) and ended incomplete because a target
    /// stopped answering connects; with `--job`, that job too. A report of
    /// findings from such a scan must say the scan did not test everything.
    /// At most [`INCOMPLETE_SCANS_LISTED`] are listed, newest first; the
    /// rest are counted in `omitted`, so the indicator never depends on how
    /// many scans there are.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn incomplete_scans(&self) -> Result<Incomplete, ExportError> {
        let conn = self.reader.connection();
        let mut jobs = std::collections::BTreeSet::new();
        jobs.extend(self.selection.job);
        self.finding_jobs(&mut |first, last| {
            jobs.extend(first);
            jobs.extend(last);
        })?;
        let host = self.selection.host.as_deref().map(canonical_host);
        let mut out = Incomplete::default();
        for id in jobs.into_iter().rev() {
            let Some(row) = crate::jobs::get(conn, id).map_err(jobs_error)? else {
                continue;
            };
            let Some(result) = row.result.as_ref() else {
                continue;
            };
            if row.kind != "scan"
                || result.get("incomplete").and_then(Value::as_str) != Some(UNREACHABLE_REASON)
            {
                continue;
            }
            let hosts = unreachable_for(result, host.as_deref());
            if !hosts.affected() {
                continue;
            }
            if out.listed.len() < INCOMPLETE_SCANS_LISTED {
                out.listed.push(json!({
                    "job": row.id,
                    "incomplete": UNREACHABLE_REASON,
                    "unreachable": hosts.rows,
                    "unreachable_omitted": hosts.omitted,
                    "unreachable_overflow": hosts.overflow,
                }));
            } else {
                out.omitted += 1;
            }
        }
        Ok(out)
    }

    /// The first and last job of every matching finding: ids only, never a
    /// row's text.
    fn finding_jobs(
        &self,
        each: &mut dyn FnMut(Option<u64>, Option<u64>),
    ) -> Result<(), ExportError> {
        self.rows_unredacted(None, &mut |row| {
            each(row.first_job, row.last_job);
            Ok(())
        })
    }

    /// Calls `each` for every matching finding row, by id, page by page,
    /// redacted as the export is ([`Source::scrub_row`]: unchanged only when
    /// the export is not redacted). `severities` narrows the selection to
    /// those severities when given.
    ///
    /// # Errors
    ///
    /// SQLite errors, or `each`'s.
    pub fn rows(
        &self,
        severities: Option<&[Severity]>,
        each: &mut dyn FnMut(FindingRow) -> Result<(), ExportError>,
    ) -> Result<(), ExportError> {
        self.rows_unredacted(severities, &mut |row| each(self.scrub_row(row)))
    }

    /// The rows as the store holds them, not redacted. Private to this
    /// module: only [`Source::rows`], [`Source::findings`] (which redacts
    /// each row it exports) and the id-only [`Source::finding_jobs`] call it.
    fn rows_unredacted(
        &self,
        severities: Option<&[Severity]>,
        each: &mut dyn FnMut(FindingRow) -> Result<(), ExportError>,
    ) -> Result<(), ExportError> {
        let mut after = None;
        loop {
            let mut query = self.selection.query(after, PAGE);
            if let Some(severities) = severities {
                query.severities = severities;
                query.min_severity = None;
            }
            let page = findings::list(self.reader.connection(), &query)?;
            let full = page.len() == PAGE;
            let Some(last) = page.last().map(|r| r.id) else {
                return Ok(());
            };
            for row in page {
                if row.id <= self.upper {
                    each(row)?;
                }
            }
            if !full || last >= self.upper {
                return Ok(());
            }
            after = Some(last);
        }
    }

    /// Calls `each` for every matching finding with its evidence.
    ///
    /// # Errors
    ///
    /// As [`Source::rows`].
    pub fn findings(
        &self,
        severities: Option<&[Severity]>,
        tally: &mut Tally,
        each: &mut dyn FnMut(Exported) -> Result<(), ExportError>,
    ) -> Result<(), ExportError> {
        // `exported` redacts the row (and its evidence) itself.
        self.rows_unredacted(severities, &mut |row| {
            let exported = self.exported(row, tally)?;
            tally.exported += 1;
            each(exported)
        })
    }

    fn exported(&self, row: FindingRow, tally: &mut Tally) -> Result<Exported, ExportError> {
        let conn = self.reader.connection();
        let evidence_total: i64 = conn.query_row(
            "SELECT count(*) FROM finding_evidence WHERE finding = ?1",
            [row.id],
            |r| r.get(0),
        )?;
        let evidence_total = u64::try_from(evidence_total).unwrap_or(0);
        let rows = findings::evidence(conn, row.id, MAX_EVIDENCE_PER_FINDING)?;
        tally.evidence_omitted += evidence_total.saturating_sub(rows.len() as u64);
        // bn-33mr9: an OAuth finding's flows carry codes and verifiers under
        // names the standard rules do not mask everywhere (`code`).
        let redactor = self.options.redactor.clone().map(|r| {
            if row.check_id.starts_with(OAUTH_CHECK_PREFIX) {
                r.with_names(OAUTH_NAMES)
            } else {
                r
            }
        });
        let evidence = rows
            .iter()
            .map(|e| self.evidence_view(e, redactor.as_ref(), tally))
            .collect::<Vec<_>>();
        Ok(Exported {
            row: self.scrub_row(row),
            evidence,
            evidence_total,
        })
    }

    // ---- redaction of the finding's own text ---------------------------

    fn text(&self, text: &str) -> String {
        self.options
            .redactor
            .as_ref()
            .map_or_else(|| text.to_owned(), |r| r.text(text))
    }

    /// A JSON value through the redactor as a JSON body: sensitive keys at
    /// any depth, secret formats in any string.
    fn json(&self, value: Value) -> Value {
        let Some(redactor) = &self.options.redactor else {
            return value;
        };
        let Ok(bytes) = serde_json::to_vec(&value) else {
            return json!({ "redacted": "[REDACTED]" });
        };
        let mut headers = Headers::default();
        headers.push("content-type", "application/json");
        serde_json::from_slice(&redactor.body_bytes(&headers, &bytes))
            .unwrap_or_else(|_| json!({ "redacted": "[REDACTED]" }))
    }

    /// `row` with its own text redacted (title, description, remediation,
    /// notes, detail, point, a doubt's source), as every export writes it.
    fn scrub_row(&self, mut row: FindingRow) -> FindingRow {
        row.title = self.text(&row.title);
        row.description = self.text(&row.description);
        row.remediation = self.text(&row.remediation);
        row.dismissed_reason = row.dismissed_reason.map(|t| self.text(&t));
        row.note = row.note.map(|t| self.text(&t));
        row.detail = self.json(row.detail);
        row.repro_note = row.repro_note.map(|n| self.json(n));
        row.group_key = row.group_key.map(|t| self.text(&t));
        row.session = row.session.map(|t| self.text(&t));
        row.endpoint.template = self.text(&row.endpoint.template);
        if let Some(doubt) = &mut row.doubt {
            doubt.source = self.text(&doubt.source);
            // bn-3gsw1: a probe's why can quote a refusal's message.
            if let Some(identity) = &mut doubt.identity {
                identity.why = identity.why.as_deref().map(|w| self.text(w));
            }
        }
        if let Some(point) = &mut row.point {
            point.point = self.json(std::mem::take(&mut point.point));
        }
        row
    }

    // ---- evidence flows ------------------------------------------------

    fn evidence_view(
        &self,
        row: &EvidenceRow,
        redactor: Option<&Redactor>,
        tally: &mut Tally,
    ) -> EvidenceView {
        let mut object = serde_json::Map::new();
        object.insert("flow".into(), json!(row.flow.map(|f| f.0)));
        object.insert("role".into(), json!(row.role));
        object.insert("job".into(), json!(row.job));
        object.insert("at".into(), json!(rfc3339(row.at)));
        object.insert("note".into(), self.json(row.note.clone()));
        if row.raw_payload {
            object.insert("raw_payload".into(), json!(true));
        }
        let mut view = EvidenceView {
            json: Value::Null,
            flow: row.flow.map(|f| f.0),
            role: row.role.as_str(),
            method: None,
            url: None,
            status: None,
            raw_payload: row.raw_payload,
        };
        if let Some(id) = row.flow {
            match self.reader.get(id) {
                Ok(Some(flow)) => {
                    self.embed(&flow, redactor, &mut object, &mut view, tally);
                }
                Ok(None) => {
                    object.insert(
                        "unavailable".into(),
                        json!("the flow is not in the store (deleted since)"),
                    );
                }
                Err(_) => {
                    object.insert(
                        "unavailable".into(),
                        json!("the flow could not be read from the store"),
                    );
                    tally.notes.push(format!(
                        "flow {} could not be read from the store and is not embedded",
                        id.0
                    ));
                }
            }
        }
        view.json = Value::Object(object);
        view
    }

    fn embed(
        &self,
        flow: &teapot_core::flow::Flow,
        redactor: Option<&Redactor>,
        object: &mut serde_json::Map<String, Value>,
        view: &mut EvidenceView,
        tally: &mut Tally,
    ) {
        let bodies = if self.options.bodies {
            crate::export::load_bodies(self.reader, flow).unwrap_or_else(|_| {
                tally.notes.push(format!(
                    "a body of flow {} could not be read from the store and is not embedded",
                    flow.id.0
                ));
                Bodies::default()
            })
        } else {
            Bodies::default()
        };
        let (mut request, mut response) = msg::exchange(flow, &bodies, msg::View::Upstream);
        let clearance = flow.provenance.clearance_on_sent();
        let chosen = redactor;
        let redactor = redactor
            .cloned()
            .or_else(|| clearance.then(Redactor::standard));
        if let Some(redactor) = &redactor {
            // bn-1iab: a raw payload request's doubtful query and body are
            // masked whole.
            let for_request = crate::export::ambiguous_request(redactor.clone(), flow);
            if clearance {
                for_request.with_clearance_identity().message(&mut request);
            } else {
                for_request.message(&mut request);
            }
            if let Some(response) = &mut response {
                redactor.message(response);
            }
        }
        if clearance && self.options.redactor.is_none() {
            tally.notes.push(format!(
                "flow {} keeps clearance-bound identity redacted even with ordinary redaction disabled",
                flow.id.0
            ));
        }
        let (method, address) = Self::address(flow, &request, chosen);
        view.method.clone_from(&method);
        view.url.clone_from(&address);
        let mut req = serde_json::Map::new();
        req.insert("method".into(), json!(method));
        req.insert("url".into(), json!(address));
        self.message_json(&request, &mut req);
        object.insert("request".into(), Value::Object(req));
        if !flow.state.is_final() {
            object.insert("state".into(), json!(flow.state.as_str()));
        }
        if let Some(response) = &response {
            let mut res = serde_json::Map::new();
            if let Line::Response { status, reason, .. } = &response.line {
                view.status = Some(*status);
                res.insert("status".into(), json!(status));
                res.insert("reason".into(), json!(lossy(reason)));
            }
            self.message_json(response, &mut res);
            object.insert("response".into(), Value::Object(res));
        } else {
            object.insert("response".into(), Value::Null);
        }
        if !flow.state.is_final() {
            tally.notes.push(format!(
                "flow {} had not ended, so its evidence may be incomplete; export again when it has",
                flow.id.0
            ));
        }
        tally.evidence_flows += 1;
    }

    /// The method and the URL of the request, redacted as the request is.
    fn address(
        flow: &teapot_core::flow::Flow,
        request: &Msg,
        redactor: Option<&Redactor>,
    ) -> (Option<String>, Option<String>) {
        let Line::Request { method, target, .. } = &request.line else {
            return (None, None);
        };
        let full = match locate(request, flow.destination.as_ref()) {
            Ok(w) => match w.request_target {
                None => w.url,
                Some(t) if url::is_absolute(&t) => t,
                Some(t) => [&w.url[..], &t[..]].concat(),
            },
            Err(_) => target.clone(),
        };
        let full = redactor.map_or_else(|| full.clone(), |r| r.url(&full));
        (Some(lossy(method)), Some(lossy(&full)))
    }

    fn message_json(&self, msg: &Msg, out: &mut serde_json::Map<String, Value>) {
        let headers: Vec<Value> = msg
            .headers
            .iter()
            .map(|h| json!({ "name": lossy(h.name()), "value": lossy(h.value()) }))
            .collect();
        out.insert("headers".into(), Value::Array(headers));
        let size = msg.body.as_ref().map(|b| b.captured_len);
        out.insert("body_bytes".into(), json!(size));
        if let Some(gap) = msg.gap {
            out.insert("body_capture".into(), json!(gap.as_str()));
        }
        if !self.options.bodies {
            return;
        }
        if let Some(body) = &msg.body {
            out.insert("body".into(), body_json(msg, body));
        }
        if !msg.notes.is_empty() {
            out.insert("notes".into(), json!(msg.notes));
        }
    }
}
