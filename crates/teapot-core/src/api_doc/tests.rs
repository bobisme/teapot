//! Tests of `core::api_doc`: each format read and normalized, the limits
//! (size, depth, nodes, strings, alias expansion, references), cycles, and
//! references to other documents counted and never followed.

#![allow(
    clippy::literal_string_with_formatting_args,
    clippy::format_push_string,
    reason = "path templates are spelled with braces; fixtures are built by appending"
)]

use super::*;

/// The CPU time this thread has used. The reader runs on the caller's thread
/// alone, so this counts its work and not the wait for a busy machine.
fn cpu_time() -> std::time::Duration {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    std::time::Duration::try_from(now).expect("a time since the thread started")
}

fn cpu_since(started: std::time::Duration) -> std::time::Duration {
    cpu_time().saturating_sub(started)
}

fn read(text: &str) -> ApiDoc {
    parse(text.as_bytes(), &Options::default()).expect("parses")
}

fn refused(text: &str) -> DocError {
    parse(text.as_bytes(), &Options::default()).expect_err("refused")
}

fn refused_with(text: &str, limits: Limits) -> DocError {
    parse(
        text.as_bytes(),
        &Options {
            server: None,
            limits,
        },
    )
    .expect_err("refused")
}

fn op<'a>(doc: &'a ApiDoc, method: &str, template: &str) -> &'a Operation {
    doc.operations
        .iter()
        .find(|o| o.method == method && o.template == template)
        .unwrap_or_else(|| panic!("no {method} {template} in {:#?}", doc.operations))
}

fn param<'a>(op: &'a Operation, location: Location, name: &str) -> &'a Param {
    op.params
        .iter()
        .find(|p| p.location == location && p.name == name)
        .unwrap_or_else(|| panic!("no {location:?} {name} in {:#?}", op.params))
}

const OPENAPI: &str = r"
openapi: 3.0.3
info:
  title: Pet store
  version: 1.2.0
servers:
  - url: https://{env}.example.test:8443/api/v3
    variables:
      env:
        default: shop
paths:
  /pets/{petId}:
    parameters:
      - $ref: '#/components/parameters/PetId'
    get:
      operationId: getPet
      summary: One pet
      parameters:
        - name: fields
          in: query
          schema: {type: array, items: {type: string}}
        - name: X-Trace
          in: header
          schema: {type: string, format: uuid}
    delete:
      parameters:
        - name: sid
          in: cookie
          schema: {type: string}
  /pets:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: {$ref: '#/components/schemas/NewPet'}
            example: {name: Rex}
  /health:
    servers:
      - url: http://status.example.test
    get: {}
components:
  parameters:
    PetId:
      name: petId
      in: path
      required: true
      schema: {type: integer, example: 7}
  schemas:
    NewPet:
      allOf:
        - $ref: '#/components/schemas/Named'
        - type: object
          required: [age]
          properties:
            age: {type: integer, default: 3}
            kind: {type: string, enum: [dog, cat]}
    Named:
      type: object
      required: [name]
      properties:
        name: {type: string}
";

#[test]
fn openapi_3_operations_parameters_and_examples() {
    let doc = read(OPENAPI);
    assert_eq!(doc.format, Format::OpenApi3);
    assert_eq!(doc.spec_version.as_deref(), Some("3.0.3"));
    assert_eq!(doc.title.as_deref(), Some("Pet store"));
    assert_eq!(doc.version.as_deref(), Some("1.2.0"));
    assert_eq!(doc.operations.len(), 4);

    let get = op(&doc, "GET", "/api/v3/pets/{petId}");
    let origin = get.origin.as_ref().expect("origin");
    assert_eq!(
        (origin.scheme.as_str(), origin.host.as_str(), origin.port),
        ("https", "shop.example.test", 8443)
    );
    assert_eq!(get.pattern, "/api/v3/pets/{*}");
    assert_eq!(get.operation_id.as_deref(), Some("getPet"));
    assert_eq!(get.summary.as_deref(), Some("One pet"));
    let pet_id = param(get, Location::Path, "petId");
    assert_eq!(pet_id.ty, ParamType::Integer);
    assert!(pet_id.required);
    assert_eq!(pet_id.example.as_deref(), Some("7"));
    assert_eq!(pet_id.example_source, Some(ExampleSource::Example));
    let fields = param(get, Location::Query, "fields");
    assert_eq!(fields.ty, ParamType::Array);
    assert!(!fields.required);
    assert_eq!(fields.example, None);
    let trace = param(get, Location::Header, "X-Trace");
    assert_eq!(
        trace.example.as_deref(),
        Some("00000000-0000-0000-0000-000000000000")
    );
    assert_eq!(trace.example_source, Some(ExampleSource::Schema));

    let delete = op(&doc, "DELETE", "/api/v3/pets/{petId}");
    assert_eq!(param(delete, Location::Cookie, "sid").ty, ParamType::String);
    assert_eq!(delete.params.len(), 2, "the path's parameter is inherited");

    let post = op(&doc, "POST", "/api/v3/pets");
    assert_eq!(post.content_type.as_deref(), Some("application/json"));
    let name = param(post, Location::Body, "name");
    assert!(name.required);
    assert_eq!(name.example.as_deref(), Some("Rex"));
    assert_eq!(name.example_source, Some(ExampleSource::Example));
    let age = param(post, Location::Body, "age");
    assert_eq!((age.ty, age.required), (ParamType::Integer, true));
    assert_eq!(age.example_source, Some(ExampleSource::Default));
    let kind = param(post, Location::Body, "kind");
    assert_eq!(kind.example.as_deref(), Some("dog"));
    assert_eq!(kind.example_source, Some(ExampleSource::Enum));

    // A path's own servers replace the document's.
    let health = op(&doc, "GET", "/health");
    assert_eq!(
        health.origin.as_ref().map(Origin::label).as_deref(),
        Some("http://status.example.test")
    );
}

#[test]
fn a_server_option_replaces_the_documents_servers() {
    let server = parse_server("http://127.0.0.1:8080/base/").expect("server");
    let doc = parse(
        OPENAPI.as_bytes(),
        &Options {
            server: Some(server),
            limits: Limits::DEFAULT,
        },
    )
    .expect("parses");
    for op in &doc.operations {
        assert_eq!(
            op.origin.as_ref().map(Origin::label).as_deref(),
            Some("http://127.0.0.1:8080"),
            "{op:?}"
        );
        assert!(op.template.starts_with("/base/"), "{}", op.template);
    }
}

#[test]
fn a_bad_server_is_refused_without_repeating_it() {
    for bad in [
        "not a url",
        "ftp://files.example.test/",
        "https://user:secret@example.test/",
        "https://example.test/?token=abc",
    ] {
        let err = parse_server(bad).expect_err(bad);
        let text = err.to_string();
        assert!(matches!(err, DocError::BadServer(_)), "{bad}: {err:?}");
        assert!(!text.contains("secret") && !text.contains("abc"), "{text}");
    }
}

#[test]
fn swagger_2_reads_host_base_path_and_body() {
    let doc = read(
        r##"{
  "swagger": "2.0",
  "info": {"title": "Old", "version": "1"},
  "host": "legacy.example.test",
  "basePath": "/v1",
  "schemes": ["http", "https"],
  "consumes": ["application/json"],
  "paths": {
    "/users/{id}": {
      "put": {
        "parameters": [
          {"name": "id", "in": "path", "required": true, "type": "integer", "x-example": 42},
          {"name": "body", "in": "body", "required": true,
           "schema": {"$ref": "#/definitions/User"}},
          {"name": "q", "in": "query", "type": "string", "enum": ["a", "b"]}
        ]
      }
    },
    "/upload": {
      "post": {
        "consumes": ["multipart/form-data"],
        "parameters": [{"name": "file", "in": "formData", "type": "file"}]
      }
    }
  },
  "definitions": {
    "User": {"type": "object", "required": ["email"],
             "properties": {"email": {"type": "string", "format": "email"}}}
  }
}"##,
    );
    assert_eq!(doc.format, Format::Swagger2);
    let put = op(&doc, "PUT", "/v1/users/{id}");
    assert_eq!(
        put.origin.as_ref().map(Origin::label).as_deref(),
        Some("https://legacy.example.test")
    );
    let id = param(put, Location::Path, "id");
    assert_eq!(
        (id.ty, id.example.as_deref()),
        (ParamType::Integer, Some("42"))
    );
    let email = param(put, Location::Body, "email");
    assert!(email.required);
    assert_eq!(email.example.as_deref(), Some("user@example.com"));
    assert_eq!(
        param(put, Location::Query, "q").example.as_deref(),
        Some("a")
    );
    assert_eq!(put.content_type.as_deref(), Some("application/json"));
    let upload = op(&doc, "POST", "/v1/upload");
    assert_eq!(param(upload, Location::Body, "file").ty, ParamType::File);
    assert_eq!(upload.content_type.as_deref(), Some("multipart/form-data"));
}

#[test]
fn postman_collection_folders_variables_and_bodies() {
    let doc = read(
        r#"{
  "info": {"name": "Shop", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
  "variable": [{"key": "baseUrl", "value": "https://shop.example.test/api"},
               {"key": "who", "value": "alice"}],
  "item": [
    {"name": "Users", "item": [
      {"name": "Get user",
       "request": {"method": "get",
                   "url": {"raw": "{{baseUrl}}/users/:id?verbose=true&who={{who}}",
                           "variable": [{"key": "id", "value": "17"}],
                           "query": [{"key": "verbose", "value": "true"},
                                     {"key": "who", "value": "{{who}}"},
                                     {"key": "off", "value": "1", "disabled": true}]},
                   "header": [{"key": "Authorization", "value": "Bearer abc.def.ghi"},
                              {"key": "Accept", "value": "application/json"}]}}
    ]},
    {"name": "Login",
     "request": {"method": "POST", "url": "{{baseUrl}}/login",
                 "body": {"mode": "raw", "raw": "{\"user\": \"alice\", \"remember\": true}",
                          "options": {"raw": {"language": "json"}}}}},
    {"name": "Unknown base", "request": {"method": "GET", "url": "{{other}}/x/{{slug}}"}},
    {"name": "Odd method", "request": {"method": "G E T", "url": "https://shop.example.test/"}}
  ]
}"#,
    );
    assert_eq!(doc.format, Format::Postman);
    assert_eq!(doc.spec_version.as_deref(), Some("v2.1.0"));
    assert_eq!(doc.title.as_deref(), Some("Shop"));
    assert_eq!(doc.skipped, 1, "the method that is not one");
    let get = op(&doc, "GET", "/api/users/{id}");
    assert_eq!(get.summary.as_deref(), Some("Get user"));
    assert_eq!(
        get.origin.as_ref().map(Origin::label).as_deref(),
        Some("https://shop.example.test")
    );
    assert_eq!(get.pattern, "/api/users/{*}");
    let id = param(get, Location::Path, "id");
    assert_eq!(
        (id.ty, id.example.as_deref()),
        (ParamType::Integer, Some("17"))
    );
    assert_eq!(id.example_source, Some(ExampleSource::Recorded));
    assert_eq!(
        param(get, Location::Query, "verbose").ty,
        ParamType::Boolean
    );
    assert_eq!(
        param(get, Location::Query, "who").example.as_deref(),
        Some("alice")
    );
    assert!(
        get.params.iter().all(|p| p.name != "off"),
        "disabled pairs are left out"
    );
    // Kept here as recorded; the store masks it before writing.
    assert!(
        param(get, Location::Header, "Authorization")
            .example
            .is_some()
    );

    let login = op(&doc, "POST", "/api/login");
    assert_eq!(login.content_type.as_deref(), Some("application/json"));
    assert_eq!(
        param(login, Location::Body, "remember").ty,
        ParamType::Boolean
    );
    assert_eq!(
        param(login, Location::Body, "user").example.as_deref(),
        Some("alice")
    );

    let unknown = op(&doc, "GET", "/x/{slug}");
    assert!(
        unknown.origin.is_none(),
        "an undefined base variable leaves it unplaced"
    );
}

#[test]
fn graphql_result_with_errors_is_refused_as_partial() {
    let partial = r#"{"data": {"__schema": {"queryType": {"name": "Q"},
      "types": [{"name": "Q", "fields": [{"name": "onlyPartial", "args": []}]}]}},
      "errors": [{"message": "introspection field failed"}]}"#;
    let error = refused(partial);
    assert!(matches!(error, DocError::Malformed(_)), "{error}");
    assert!(error.to_string().contains("introspection field failed"));
    // Empty or null `errors` is a clean result.
    for clean in [r#""errors": []"#, r#""errors": null"#] {
        let text = format!(
            r#"{{"data": {{"__schema": {{"queryType": {{"name": "Q"}}, "types": [
              {{"name": "Q", "fields": [{{"name": "ok", "args": []}}]}}]}}}}, {clean}}}"#
        );
        assert_eq!(read(&text).operations.len(), 1, "{clean}");
    }
}

#[test]
fn graphql_errors_are_not_laundered_by_a_repeated_member_or_shown_cut_before_redaction() {
    let schema = r#""data": {"__schema": {"queryType": {"name": "Q"},
      "types": [{"name": "Q", "fields": [{"name": "onlyPartial", "args": []}]}]}}"#;
    // The last `errors` would hide the first: the repeat is refused, either order.
    for text in [
        format!(r#"{{{schema}, "errors": [{{"message": "failed"}}], "errors": []}}"#),
        format!(r#"{{{schema}, "errors": [], "errors": [{{"message": "failed"}}]}}"#),
        format!(r#"{{"data": {{"__schema": {{}}, "__schema": {{}}}}, {schema}}}"#),
    ] {
        let error = refused(&text);
        assert!(matches!(error, DocError::Syntax { .. }), "{error}: {text}");
    }
    // The server's message is never shown cut through its credentials.
    let message = format!("{} https://alice:p4ss@host.test", "x".repeat(101));
    let text = format!(r#"{{{schema}, "errors": [{{"message": "{message}"}}]}}"#);
    let shown = refused(&text).to_string();
    assert!(!shown.contains("alice"), "{shown}");
    assert!(!shown.contains("p4ss"), "{shown}");
    assert!(shown.contains("GraphQL errors"), "{shown}");
}

#[test]
fn graphql_introspection_fields_are_operations() {
    let doc = read(
        r#"{"data": {"__schema": {
  "queryType": {"name": "Query"},
  "mutationType": {"name": "Mutation"},
  "subscriptionType": null,
  "types": [
    {"kind": "OBJECT", "name": "Query", "fields": [
      {"name": "user", "description": "One user",
       "args": [{"name": "id", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "ID"}}},
                {"name": "role", "type": {"kind": "ENUM", "name": "Role"}},
                {"name": "first", "type": {"kind": "SCALAR", "name": "Int"}, "defaultValue": "10"}]}]},
    {"kind": "OBJECT", "name": "Mutation", "fields": [
      {"name": "login", "args": [{"name": "input", "type": {"kind": "NON_NULL",
        "ofType": {"kind": "INPUT_OBJECT", "name": "LoginInput"}}}]}]},
    {"kind": "ENUM", "name": "Role", "enumValues": [{"name": "ADMIN"}, {"name": "USER"}]}
  ]}}}"#,
    );
    assert_eq!(doc.format, Format::GraphQl);
    assert_eq!(doc.operations.len(), 2);
    let user = doc
        .operations
        .iter()
        .find(|o| o.graphql.as_deref() == Some("query user"))
        .expect("query user");
    assert_eq!(
        (user.method.as_str(), user.template.as_str()),
        ("POST", "/graphql")
    );
    assert!(user.origin.is_none());
    let id = param(user, Location::Argument, "id");
    assert_eq!((id.ty, id.required), (ParamType::String, true));
    assert_eq!(
        param(user, Location::Argument, "role").example.as_deref(),
        Some("ADMIN")
    );
    let first = param(user, Location::Argument, "first");
    assert_eq!(first.example_source, Some(ExampleSource::Default));
    let login = doc
        .operations
        .iter()
        .find(|o| o.graphql.as_deref() == Some("mutation login"))
        .expect("mutation login");
    assert_eq!(
        param(login, Location::Argument, "input").ty,
        ParamType::Object
    );

    let placed = parse(
        b"{\"__schema\": {\"queryType\": {\"name\": \"Q\"}, \"types\": [{\"name\": \"Q\", \"fields\": [{\"name\": \"a\", \"args\": []}]}]}}",
        &Options {
            server: Some(parse_server("https://api.example.test/gql").expect("server")),
            limits: Limits::DEFAULT,
        },
    )
    .expect("parses");
    assert_eq!(placed.operations[0].template, "/gql");
    assert!(placed.operations[0].origin.is_some());
}

#[test]
fn the_pattern_is_the_site_maps_spelling() {
    assert_eq!(normal::pattern("/v1/orders/{id}"), "/v1/orders/{*}");
    // A literal the site map would template is templated the same way.
    assert_eq!(normal::pattern("/v1/orders/42"), "/v1/orders/{id}");
    assert_eq!(normal::pattern("/files/{name}.json"), "/files/{*}");
    assert_eq!(normal::pattern("/a b"), "/a%20b");
    assert_eq!(normal::pattern("/"), "/");
    assert_eq!(
        normal::template("/base/", "//x//y/"),
        Some("/base/x/y".to_owned())
    );
}

#[test]
fn a_repeated_operation_is_merged_and_the_order_is_by_key() {
    let doc = read(
        r#"{"info": {"name": "c"}, "item": [
            {"request": {"method": "GET", "url": "https://a.test/x?b=1"}},
            {"request": {"method": "GET", "url": "https://a.test/x?a=1"}},
            {"request": {"method": "DELETE", "url": "https://a.test/x"}}]}"#,
    );
    assert_eq!(doc.operations.len(), 2);
    assert_eq!(doc.operations[0].method, "DELETE");
    let get = &doc.operations[1];
    let names: Vec<&str> = get.params.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["a", "b"]);
}

#[test]
fn the_same_input_gives_the_same_fingerprint() {
    let a = read(OPENAPI);
    let b = read(OPENAPI);
    assert_eq!(a.fingerprint(), b.fingerprint());
    let c = read(&OPENAPI.replace("One pet", "A pet"));
    assert_ne!(a.fingerprint(), c.fingerprint());
    assert!(digest(b"x").starts_with("sha256:"));
}

// ---- references ------------------------------------------------------------

#[test]
fn references_to_other_documents_are_counted_and_never_followed() {
    let doc = read(
        r"
openapi: 3.1.0
info: {title: t, version: '1'}
servers: [{url: 'https://api.example.test'}]
paths:
  /a:
    get:
      parameters:
        - $ref: 'http://127.0.0.1:9/params.yaml#/P'
        - name: q
          in: query
          schema: {$ref: '/etc/passwd#/x'}
      requestBody:
        content:
          application/json:
            schema: {$ref: './common.yaml#/Body'}
  /b:
    $ref: 'https://example.test/paths.yaml#/b'
",
    );
    assert_eq!(doc.external_refs, 4);
    assert_eq!(
        doc.skipped, 2,
        "the parameter and the path item that are only references"
    );
    let a = op(&doc, "GET", "/a");
    assert_eq!(a.params.len(), 1);
    assert_eq!(param(a, Location::Query, "q").ty, ParamType::Unknown);
}

#[test]
fn a_reference_cycle_is_refused() {
    let err = refused(
        r"
openapi: 3.0.0
info: {title: t, version: '1'}
paths:
  /a:
    get:
      parameters:
        - $ref: '#/components/parameters/A'
components:
  parameters:
    A: {$ref: '#/components/parameters/B'}
    B: {$ref: '#/components/parameters/A'}
",
    );
    assert!(matches!(err, DocError::RefCycle { .. }), "{err:?}");
    let self_ref =
        refused(r##"{"openapi": "3.0.0", "info": {}, "paths": {"/a": {"$ref": "#/paths/~1a"}}}"##);
    assert!(
        matches!(self_ref, DocError::RefCycle { .. }),
        "{self_ref:?}"
    );
}

#[test]
fn an_all_of_that_contains_itself_is_refused_and_a_recursive_schema_is_not() {
    let looped = refused(
        r"
openapi: 3.0.0
info: {title: t, version: '1'}
paths:
  /a:
    post:
      requestBody:
        content:
          application/json:
            schema: {$ref: '#/components/schemas/A'}
components:
  schemas:
    A:
      allOf: [{$ref: '#/components/schemas/A'}]
",
    );
    assert!(matches!(looped, DocError::RefCycle { .. }), "{looped:?}");
    // A tree node refers to itself through a property: valid, not walked.
    let tree = read(
        r"
openapi: 3.0.0
info: {title: t, version: '1'}
paths:
  /a:
    post:
      requestBody:
        content:
          application/json:
            schema: {$ref: '#/components/schemas/Node'}
components:
  schemas:
    Node:
      type: object
      properties:
        children: {type: array, items: {$ref: '#/components/schemas/Node'}}
        parent: {$ref: '#/components/schemas/Node'}
",
    );
    let a = op(&tree, "POST", "/a");
    assert_eq!(param(a, Location::Body, "children").ty, ParamType::Array);
    assert_eq!(param(a, Location::Body, "parent").ty, ParamType::Object);
}

#[test]
fn a_reference_to_nothing_is_refused() {
    let err = refused(
        r##"{"openapi": "3.0.0", "info": {}, "paths": {"/a": {"get": {"parameters": [{"$ref": "#/nope"}]}}}}"##,
    );
    assert!(matches!(err, DocError::RefMissing { .. }), "{err:?}");
}

#[test]
fn reference_steps_are_bounded() {
    // A chain of 40 distinct references, under a limit of 10 steps.
    let mut params = String::new();
    for i in 0..40 {
        params.push_str(&format!(
            r##""P{i}": {{"$ref": "#/components/parameters/P{}"}},"##,
            i + 1
        ));
    }
    params.push_str(r#""P40": {"name": "x", "in": "query"}"#);
    let text = format!(
        r##"{{"openapi": "3.0.0", "info": {{}}, "paths": {{"/a": {{"get": {{"parameters": [{{"$ref": "#/components/parameters/P0"}}]}}}}}}, "components": {{"parameters": {{{params}}}}}}}"##
    );
    assert!(parse(text.as_bytes(), &Options::default()).is_ok());
    let err = refused_with(
        &text,
        Limits {
            max_ref_follows: 10,
            ..Limits::DEFAULT
        },
    );
    assert_eq!(err, DocError::TooComplex { limit: 10 });
}

// ---- hostile input -----------------------------------------------------------

#[test]
fn billion_laughs_stops_at_the_node_limit_before_copying() {
    let mut text = String::from(
        "openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {}\nx0: &a0 [lol, lol, lol, lol, lol, lol, lol, lol, lol, lol]\n",
    );
    for i in 1..10 {
        let prev = i - 1;
        text.push_str(&format!(
            "x{i}: &a{i} [*a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}]\n"
        ));
    }
    // 10^10 values once expanded, from under 1 KiB of text.
    assert!(text.len() < 1024);
    let started = std::time::Instant::now();
    let err = refused(&text);
    assert!(matches!(err, DocError::TooManyNodes { .. }), "{err:?}");
    // Bounded work: the refusal comes long before anything like 10^10
    // copies (generous for a loaded debug build).
    assert!(started.elapsed() < std::time::Duration::from_secs(30));
}

#[test]
fn an_alias_of_a_long_string_is_bounded_by_the_text_limit() {
    let long = "a".repeat(1000);
    let mut text = format!("openapi: 3.0.0\ninfo: {{}}\npaths: {{}}\ns: &s {long}\nl: [");
    for _ in 0..200 {
        text.push_str("*s, ");
    }
    text.push_str("*s]\n");
    let err = refused_with(
        &text,
        Limits {
            max_expanded: 100_000,
            ..Limits::DEFAULT
        },
    );
    assert_eq!(err, DocError::Expansion { limit: 100_000 });
}

#[test]
fn deep_nesting_is_refused_in_json_and_yaml() {
    let json = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert_eq!(refused(&json), DocError::TooDeep { limit: 64 });
    let yaml = format!("a: {}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert_eq!(refused(&yaml), DocError::TooDeep { limit: 64 });
    let mut block = String::new();
    for i in 0..100 {
        block.push_str(&" ".repeat(i));
        block.push_str("k:\n");
    }
    assert_eq!(refused(&block), DocError::TooDeep { limit: 64 });
    // Brackets inside a JSON string do not count.
    let quoted = format!(
        r#"{{"openapi": "3.0.0", "info": {{"title": "{}"}}, "paths": {{}}}}"#,
        "[".repeat(200)
    );
    assert!(parse(quoted.as_bytes(), &Options::default()).is_ok());
    // An alias cannot carry a deep anchor deeper than the limit.
    let mut nested = String::from("a: &d ");
    nested.push_str(&"[".repeat(40));
    nested.push_str(&"]".repeat(40));
    nested.push_str("\nb: ");
    nested.push_str(&"[".repeat(30));
    nested.push_str("*d");
    nested.push_str(&"]".repeat(30));
    assert_eq!(refused(&nested), DocError::TooDeep { limit: 64 });
}

#[test]
fn a_huge_scalar_and_a_huge_document_are_refused() {
    let limits = Limits {
        max_scalar: 1000,
        ..Limits::DEFAULT
    };
    let json = format!(r#"{{"openapi": "3.0.0", "x": "{}"}}"#, "a".repeat(2000));
    assert_eq!(
        refused_with(&json, limits),
        DocError::ScalarTooLarge { limit: 1000 }
    );
    let yaml = format!("openapi: 3.0.0\nx: {}\n", "a".repeat(2000));
    assert_eq!(
        refused_with(&yaml, limits),
        DocError::ScalarTooLarge { limit: 1000 }
    );
    let big = Limits {
        max_bytes: 100,
        ..Limits::DEFAULT
    };
    assert_eq!(
        refused_with(&"#".repeat(101), big),
        DocError::TooLarge { limit: 100 }
    );
}

#[test]
fn too_many_operations_or_parameters_are_refused() {
    let mut paths = String::new();
    for i in 0..30 {
        if i > 0 {
            paths.push(',');
        }
        paths.push_str(&format!(r#""/p{i}": {{"get": {{}}}}"#));
    }
    let text = format!(r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{{paths}}}}}"#);
    let err = refused_with(
        &text,
        Limits {
            max_operations: 20,
            ..Limits::DEFAULT
        },
    );
    assert_eq!(err, DocError::TooManyOperations { limit: 20 });
    let mut params = String::new();
    for i in 0..30 {
        if i > 0 {
            params.push(',');
        }
        params.push_str(&format!(r#"{{"name": "p{i}", "in": "query"}}"#));
    }
    let text = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{"/a": {{"get": {{"parameters": [{params}]}}}}}}}}"#
    );
    let err = refused_with(
        &text,
        Limits {
            max_parameters: 20,
            ..Limits::DEFAULT
        },
    );
    assert_eq!(err, DocError::TooManyParameters { limit: 20 });
}

#[test]
fn malformed_and_unknown_input_is_refused() {
    assert!(matches!(
        refused("{\"openapi\": "),
        DocError::Syntax { syntax: "JSON", .. }
    ));
    assert!(matches!(
        refused("a: [b"),
        DocError::Syntax { syntax: "YAML", .. }
    ));
    assert_eq!(refused("just: text"), DocError::UnknownFormat);
    assert_eq!(refused("[]"), DocError::UnknownFormat);
    assert!(matches!(
        refused("openapi: 2.5.0\n"),
        DocError::Unsupported { .. }
    ));
    assert!(matches!(
        refused("swagger: '1.2'\n"),
        DocError::Unsupported { .. }
    ));
    assert!(matches!(
        refused(r#"{"info": {"schema": "https://schema.getpostman.com/json/collection/v1/x"}}"#),
        DocError::Unsupported { .. }
    ));
    assert_eq!(
        parse(b"\xff\xfe", &Options::default()).expect_err("bytes"),
        DocError::NotUtf8
    );
    assert!(matches!(
        refused("openapi: 3.0.0\npaths: [1]\n"),
        DocError::Malformed(_)
    ));
    assert!(matches!(refused("a: 1\na: 2\n"), DocError::Malformed(_)));
    assert!(matches!(
        refused("a: 1\n---\nb: 2\n"),
        DocError::Malformed(_)
    ));
    assert!(matches!(refused("? [a]\n: b\n"), DocError::Malformed(_)));
}

#[test]
fn yaml_scalars_follow_the_core_schema() {
    let doc = read(
        r"
swagger: 2.0
info: {title: t, version: 1.0}
host: h.example.test
paths:
  /a:
    get:
      parameters:
        - {name: n, in: query, type: integer, default: 0x1F}
        - {name: s, in: query, type: string, default: '0x1F'}
        - {name: f, in: query, type: number, default: 1.5e3}
",
    );
    let a = op(&doc, "GET", "/a");
    assert_eq!(
        param(a, Location::Query, "n").example.as_deref(),
        Some("31")
    );
    assert_eq!(
        param(a, Location::Query, "s").example.as_deref(),
        Some("0x1F")
    );
    assert_eq!(
        param(a, Location::Query, "f").example.as_deref(),
        Some("1500.0")
    );
}

// ---- the budget, charged as the work happens (review cr-2xjsjy) -------------

/// Levels of objects and arrays in `value`, walked without recursion.
fn height(value: &Value) -> usize {
    let mut deepest = 0;
    let mut stack = vec![(value, 0usize)];
    while let Some((value, above)) = stack.pop() {
        let children: Vec<&Value> = match value {
            Value::Array(items) => items.iter().collect(),
            Value::Object(map) => map.values().collect(),
            _ => continue,
        };
        deepest = deepest.max(above + 1);
        stack.extend(children.into_iter().map(|c| (c, above + 1)));
    }
    deepest
}

/// `n` operations or parameters as JSON list items made by `item`.
fn items(n: usize, item: impl Fn(usize) -> String) -> String {
    (0..n).map(item).collect::<Vec<_>>().join(",")
}

#[test]
fn server_variables_are_substituted_once_and_charged_before_they_are_copied() {
    // th-19eucs: v00's default names v01 twice, v01's names v02 twice, ...
    // Expanded again and again this doubles to 2^30 bytes; substituted in
    // one pass (a default is not itself a template) it is a URL still
    // holding `{v01}`, which is not usable: the operation is unplaced.
    let mut variables = String::new();
    for i in 0..30 {
        let next = i + 1;
        variables.push_str(&format!(
            "\"v{i:02}\": {{\"default\": \"{{v{next:02}}}{{v{next:02}}}\"}},"
        ));
    }
    variables.push_str(r#""v30": {"default": "x"}"#);
    let doubling = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "servers": [{{"url": "https://api.example.test/{{v00}}", "variables": {{{variables}}}}}], "paths": {{"/a": {{"get": {{}}}}}}}}"#
    );
    let started = cpu_time();
    let doc = read(&doubling);
    assert!(cpu_since(started) < std::time::Duration::from_secs(1));
    assert_eq!(doc.operations.len(), 1);
    assert!(doc.operations[0].origin.is_none(), "{doc:?}");

    // A 1 MiB default used 2048 times in one URL: refused at the first copy
    // that would pass one string's limit, before it is made.
    let long = "a".repeat(1 << 20);
    let wide = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "servers": [{{"url": "https://{}.example.test/", "variables": {{"k": {{"default": "{long}"}}}}}}], "paths": {{"/a": {{"get": {{}}}}}}}}"#,
        "{k}".repeat(2048)
    );
    let started = std::time::Instant::now();
    assert_eq!(refused(&wide), DocError::ScalarTooLarge { limit: 1 << 20 });
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn postman_variables_are_charged_before_they_are_copied() {
    // th-19eucs: a 1 MiB variable and 2048 `{{k}}` in one value. An example
    // (a query value, a header, a form field, the raw URL's query) stops at
    // the example limit before the first copy: the parameter is kept with no
    // example and nothing past 1 KiB is made. The authority stops the same
    // way at one string's limit: the request is unplaced.
    let long = "a".repeat(1 << 20);
    let many = "{{k}}".repeat(2048);
    let collection = |request: &str| {
        format!(
            r#"{{"info": {{"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/"}}, "variable": [{{"key": "k", "value": "{long}"}}], "item": [{{"request": {request}}}]}}"#
        )
    };
    let examples = [
        (
            Location::Query,
            "q",
            format!(
                r#"{{"method": "GET", "url": {{"raw": "https://a.test/x", "query": [{{"key": "q", "value": "{many}"}}]}}}}"#
            ),
        ),
        (
            Location::Header,
            "X-K",
            format!(
                r#"{{"method": "GET", "url": "https://a.test/x", "header": [{{"key": "X-K", "value": "{many}"}}]}}"#
            ),
        ),
        (
            Location::Body,
            "f",
            format!(
                r#"{{"method": "POST", "url": "https://a.test/x", "body": {{"mode": "urlencoded", "urlencoded": [{{"key": "f", "value": "{many}"}}]}}}}"#
            ),
        ),
        (
            Location::Query,
            "q",
            format!(r#"{{"method": "GET", "url": "https://a.test/x?q={many}"}}"#),
        ),
    ];
    for (location, name, request) in examples {
        let started = std::time::Instant::now();
        let doc = read(&collection(&request));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let p = param(&doc.operations[0], location, name);
        assert_eq!(p.example, None, "{location:?} {name}");
    }
    let started = std::time::Instant::now();
    let doc = read(&collection(&format!(
        r#"{{"method": "GET", "url": "https://{many}/x"}}"#
    )));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert!(doc.operations[0].origin.is_none());
    // Every copy is charged to the document's total too: 1 KiB, a thousand
    // times, past a total of 512 KiB.
    let kib = "b".repeat(1024);
    let pairs = items(1000, |i| {
        format!(r#"{{"key": "q{i}", "value": "{{{{k}}}}"}}"#)
    });
    let text = format!(
        r#"{{"info": {{"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/"}}, "variable": [{{"key": "k", "value": "{kib}"}}], "item": [{{"request": {{"url": {{"raw": "https://a.test/", "query": [{pairs}]}}}}}}]}}"#
    );
    let err = refused_with(
        &text,
        Limits {
            max_expanded: 512 << 10,
            max_parameters: 2000,
            ..Limits::DEFAULT
        },
    );
    assert_eq!(err, DocError::Expansion { limit: 512 << 10 });
}

#[test]
fn thirty_thousand_parameters_are_refused_promptly() {
    // th-252yix: refused at the 513th entry, not after building 30,000 and
    // searching them.
    let params = items(30_000, |i| format!(r#"{{"name": "p{i}", "in": "query"}}"#));
    let text = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{"/a": {{"get": {{"parameters": [{params}]}}}}}}}}"#
    );
    let started = cpu_time();
    assert_eq!(refused(&text), DocError::TooManyParameters { limit: 512 });
    let took = cpu_since(started);
    assert!(
        took < std::time::Duration::from_secs(1),
        "took {took:?} (debug build)"
    );
    // Refused at the cap, while the entries are read: the last of 30,000 is
    // a reference to nothing, which a reader that read them all would
    // report instead.
    let broken = items(29_999, |i| format!(r#"{{"name": "p{i}", "in": "query"}}"#));
    let text = format!(
        r##"{{"openapi": "3.0.0", "info": {{}}, "paths": {{"/a": {{"get": {{"parameters": [{broken}, {{"$ref": "#/nowhere"}}]}}}}}}}}"##
    );
    assert_eq!(refused(&text), DocError::TooManyParameters { limit: 512 });
    // The same name 30,000 times: each entry counts, a repeat too.
    let same = items(30_000, |_| r#"{"name": "p", "in": "query"}"#.to_owned());
    let text = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{"/a": {{"get": {{"parameters": [{same}]}}}}}}}}"#
    );
    assert_eq!(refused(&text), DocError::TooManyParameters { limit: 512 });
}

#[test]
fn every_format_counts_its_parameters_as_it_reads_them() {
    // th-252yix: 30 entries under a limit of 20, in each place a reader
    // emits parameters.
    let limits = Limits {
        max_parameters: 20,
        ..Limits::DEFAULT
    };
    let over = DocError::TooManyParameters { limit: 20 };
    let props = items(30, |i| format!(r#""f{i}": {{"type": "string"}}"#));
    let half = |from: usize| items(15, |i| format!(r#""f{}": {{"type": "string"}}"#, from + i));
    let openapi_body = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{"/a": {{"post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"type": "object", "properties": {{{props}}}}}}}}}}}}}}}}}}}"#
    );
    let all_of = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{"/a": {{"post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"allOf": [{{"properties": {{{}}}}}, {{"properties": {{{}}}}}]}}}}}}}}}}}}}}}}"#,
        half(0),
        half(15)
    );
    // The same 15 properties in both members: 30 entries read.
    let all_of_repeated = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{"/a": {{"post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"allOf": [{{"properties": {{{}}}}}, {{"properties": {{{}}}}}]}}}}}}}}}}}}}}}}"#,
        half(0),
        half(0)
    );
    let swagger_form = format!(
        r#"{{"swagger": "2.0", "info": {{}}, "paths": {{"/a": {{"post": {{"parameters": [{}]}}}}}}}}"#,
        items(30, |i| format!(
            r#"{{"name": "f{i}", "in": "formData", "type": "string"}}"#
        ))
    );
    let swagger_body = format!(
        r#"{{"swagger": "2.0", "info": {{}}, "paths": {{"/a": {{"post": {{"parameters": [{{"name": "b", "in": "body", "schema": {{"properties": {{{props}}}}}}}]}}}}}}}}"#
    );
    // Path-level parameters and the operation's own, 15 each.
    let path_and_op = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{"/a": {{"parameters": [{}], "get": {{"parameters": [{}]}}}}}}}}"#,
        items(15, |i| format!(r#"{{"name": "p{i}", "in": "query"}}"#)),
        items(15, |i| format!(r#"{{"name": "p{i}", "in": "header"}}"#))
    );
    let postman = |request: String| {
        format!(
            r#"{{"info": {{"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/"}}, "item": [{{"request": {request}}}]}}"#
        )
    };
    let pairs = items(30, |i| format!(r#"{{"key": "k{i}", "value": "v"}}"#));
    let postman_query = postman(format!(
        r#"{{"url": {{"raw": "https://a.test/", "query": [{pairs}]}}}}"#
    ));
    let postman_raw_query = postman(format!(
        r#"{{"url": "https://a.test/?{}"}}"#,
        (0..30)
            .map(|i| format!("k{i}=v"))
            .collect::<Vec<_>>()
            .join("&")
    ));
    let postman_header = postman(format!(
        r#"{{"url": "https://a.test/", "header": [{pairs}]}}"#
    ));
    let postman_form = postman(format!(
        r#"{{"method": "POST", "url": "https://a.test/", "body": {{"mode": "formdata", "formdata": [{pairs}]}}}}"#
    ));
    let raw = (0..30)
        .map(|i| format!(r#"\"k{i}\": 1"#))
        .collect::<Vec<_>>()
        .join(", ");
    let postman_raw_json = postman(format!(
        r#"{{"method": "POST", "url": "https://a.test/", "body": {{"mode": "raw", "raw": "{{{raw}}}", "options": {{"raw": {{"language": "json"}}}}}}}}"#
    ));
    // Disabled entries are read too, so they count.
    let disabled = items(30, |i| {
        format!(r#"{{"key": "k{i}", "value": "v", "disabled": true}}"#)
    });
    let postman_disabled = postman(format!(
        r#"{{"url": {{"raw": "https://a.test/", "query": [{disabled}]}}}}"#
    ));
    let graphql = format!(
        r#"{{"__schema": {{"queryType": {{"name": "Q"}}, "types": [{{"name": "Q", "fields": [{{"name": "f", "args": [{}]}}]}}]}}}}"#,
        items(30, |i| format!(
            r#"{{"name": "a{i}", "type": {{"kind": "SCALAR", "name": "Int"}}}}"#
        ))
    );
    for (what, text) in [
        ("openapi body", openapi_body),
        ("allOf", all_of),
        ("allOf repeated", all_of_repeated),
        ("swagger formData", swagger_form),
        ("swagger body", swagger_body),
        ("path and operation", path_and_op),
        ("postman query", postman_query),
        ("postman raw query", postman_raw_query),
        ("postman header", postman_header),
        ("postman formdata", postman_form),
        ("postman raw json", postman_raw_json),
        ("postman disabled", postman_disabled),
        ("graphql", graphql),
    ] {
        assert_eq!(refused_with(&text, limits), over, "{what}");
    }
}

#[test]
fn every_format_counts_its_operations_as_it_reads_them() {
    // th-252yix: 30 operations under a limit of 20; the same method and
    // path 30 times counts 30, though it merges into one.
    let limits = Limits {
        max_operations: 20,
        ..Limits::DEFAULT
    };
    let over = DocError::TooManyOperations { limit: 20 };
    let same = items(30, |_| {
        r#"{"request": {"method": "GET", "url": "https://a.test/x"}}"#.to_owned()
    });
    let postman_same = format!(r#"{{"info": {{"name": "c"}}, "item": [{same}]}}"#);
    let postman_many = format!(
        r#"{{"info": {{"name": "c"}}, "item": [{}]}}"#,
        items(30, |i| format!(r#"{{"request": "https://a.test/x{i}"}}"#))
    );
    let graphql = format!(
        r#"{{"__schema": {{"queryType": {{"name": "Q"}}, "types": [{{"name": "Q", "fields": [{}]}}]}}}}"#,
        items(30, |_| r#"{"name": "f"}"#.to_owned())
    );
    let openapi = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{{}}}}}"#,
        items(4, |i| format!(
            r#""/p{i}": {{"get": {{}}, "put": {{}}, "post": {{}}, "delete": {{}}, "patch": {{}}, "head": {{}}}}"#
        ))
    );
    // `//a` and `/a/` are the same template: merged, but each counted.
    let openapi_same = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{{}}}}}"#,
        items(30, |i| format!(r#""/a{}": {{"get": {{}}}}"#, "/".repeat(i)))
    );
    for (what, text) in [
        ("postman same", postman_same),
        ("postman many", postman_many),
        ("graphql", graphql),
        ("openapi", openapi),
        ("openapi same", openapi_same),
    ] {
        assert_eq!(refused_with(&text, limits), over, "{what}");
    }
    // A repeated operation merges its parameters into the first: what the
    // merge makes is held to the limit too.
    let request = |from: usize| {
        format!(
            r#"{{"request": {{"url": {{"raw": "https://a.test/x", "query": [{}]}}}}}}"#,
            items(15, |i| format!(
                r#"{{"key": "k{}", "value": "v"}}"#,
                from + i
            ))
        )
    };
    let merged = format!(
        r#"{{"info": {{"name": "c"}}, "item": [{}, {}]}}"#,
        request(0),
        request(15)
    );
    assert_eq!(
        refused_with(
            &merged,
            Limits {
                max_parameters: 20,
                ..Limits::DEFAULT
            }
        ),
        DocError::TooManyParameters { limit: 20 }
    );
}

#[test]
fn what_the_readers_emit_is_charged_to_the_documents_total() {
    // One body of 200 properties with 1000-byte examples, used by 500
    // operations through one reference: 100 MB of parameters from a 250 KB
    // document, refused at the total.
    let example = "e".repeat(1000);
    let props = items(200, |i| {
        format!(r#""f{i}": {{"type": "string", "example": "{example}"}}"#)
    });
    let paths = items(500, |i| {
        format!(
            r##""/p{i}": {{"post": {{"requestBody": {{"$ref": "#/components/requestBodies/B"}}}}}}"##
        )
    });
    let text = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{{paths}}}, "components": {{"requestBodies": {{"B": {{"content": {{"application/json": {{"schema": {{"properties": {{{props}}}}}}}}}}}}}}}}}"#
    );
    assert!(text.len() < 300_000);
    assert_eq!(
        refused(&text),
        DocError::Expansion {
            limit: Limits::DEFAULT.max_expanded
        }
    );
}

#[test]
fn a_long_reference_chain_costs_one_step_each() {
    // th-3sfwe4: P0 refers to P1, ... P99999 to P100000. With the reference
    // to P0 that is 100,001 steps, one past the default limit: refused
    // promptly. One link shorter, the chain is read, in time linear in its
    // length.
    fn chain(links: usize) -> String {
        let mut params = String::new();
        for i in 0..links {
            params.push_str(&format!(
                r##""P{i}": {{"$ref": "#/components/parameters/P{}"}},"##,
                i + 1
            ));
        }
        params.push_str(&format!(r#""P{links}": {{"name": "q", "in": "query"}}"#));
        format!(
            r##"{{"openapi": "3.0.0", "info": {{}}, "paths": {{"/a": {{"get": {{"parameters": [{{"$ref": "#/components/parameters/P0"}}]}}}}}}, "components": {{"parameters": {{{params}}}}}}}"##
        )
    }
    let started = cpu_time();
    assert_eq!(
        refused(&chain(100_000)),
        DocError::TooComplex { limit: 100_000 }
    );
    let doc = read(&chain(99_999));
    let took = cpu_since(started);
    assert_eq!(doc.operations[0].params[0].name, "q");
    // Both chains take about 0.3 s here; a check that scanned the chain at
    // each step (about 10^10 comparisons) took 13 s.
    assert!(
        took < std::time::Duration::from_secs(3),
        "took {took:?} (debug build)"
    );
}

#[test]
fn json_is_charged_as_it_is_read_and_stops_at_the_limit() {
    // th-f01197: 3,000,000 nulls. The visitor stops at the 1,000,001st value:
    // the rest is never made.
    let mut text = String::from(r#"{"openapi": "3.0.0", "paths": {}, "junk": ["#);
    text.push_str(&"null,".repeat(3_000_000));
    text.push_str("null]}");
    assert!(text.len() < 16 << 20);
    let budget = budget::Budget::new(Limits::DEFAULT);
    assert_eq!(
        tree::json(&text, &budget),
        Err(DocError::TooManyNodes { limit: 1_000_000 })
    );
    assert_eq!(budget.nodes(), 1_000_000, "nothing past the limit was made");
    assert_eq!(refused(&text), DocError::TooManyNodes { limit: 1_000_000 });

    // Many short keys are charged as values and as text when they are read.
    let keys = items(100_000, |i| format!(r#""{i:x}": 0"#));
    let text = format!(r#"{{"openapi": "3.0.0", "paths": {{}}, "x": {{{keys}}}}}"#);
    let budget = budget::Budget::new(Limits {
        max_expanded: 100_000,
        ..Limits::DEFAULT
    });
    assert_eq!(
        tree::json(&text, &budget),
        Err(DocError::Expansion { limit: 100_000 })
    );
    assert!(budget.bytes() <= 100_000);
    let budget = budget::Budget::new(Limits {
        max_nodes: 50_000,
        ..Limits::DEFAULT
    });
    assert_eq!(
        tree::json(&text, &budget),
        Err(DocError::TooManyNodes { limit: 50_000 })
    );

    // Depth: 64 levels are read, 65 are not, refused by the visitor (not by
    // `serde_json`'s own limit of 128).
    let nest = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    let deepest = tree::json(&nest(64), &budget::Budget::new(Limits::DEFAULT)).expect("64");
    assert_eq!(height(&deepest), 64);
    assert_eq!(
        tree::json(&nest(65), &budget::Budget::new(Limits::DEFAULT)),
        Err(DocError::TooDeep { limit: 64 })
    );
    assert_eq!(
        tree::json(&nest(200), &budget::Budget::new(Limits::DEFAULT)),
        Err(DocError::TooDeep { limit: 64 })
    );
    // A syntax error is still one.
    assert!(matches!(
        tree::json("[1, 2", &budget::Budget::new(Limits::DEFAULT)),
        Err(DocError::Syntax { syntax: "JSON", .. })
    ));
}

#[test]
fn an_alias_carries_its_height_into_the_collection_it_is_placed_in() {
    // th-1yv5ts: each line is one collection below the root, but a{k} is
    // k + 1 arrays deep through its alias.
    let chain = |last: usize| {
        let mut text = String::from("openapi: 3.0.0\npaths: {}\na0: &a0 [x]\n");
        for i in 1..=last {
            text.push_str(&format!("a{i}: &a{i} [*a{}]\n", i - 1));
        }
        text
    };
    assert_eq!(refused(&chain(65)), DocError::TooDeep { limit: 64 });
    // The root mapping and 63 arrays: 64 levels, the deepest accepted.
    assert_eq!(refused(&chain(63)), DocError::TooDeep { limit: 64 });
    let budget = budget::Budget::new(Limits::DEFAULT);
    let deepest = tree::yaml(&chain(62), &budget).expect("64 levels");
    // Dropping it recurses once per level: at most the limit.
    assert_eq!(height(&deepest), 64);
    drop(deepest);
    // Through a mapping, and an alias as a mapping's value.
    let mut text = String::from("m0: &m0 {k: x}\n");
    for i in 1..=63 {
        text.push_str(&format!("m{i}: &m{i} {{k: *m{}}}\n", i - 1));
    }
    assert_eq!(refused(&text), DocError::TooDeep { limit: 64 });
}

#[test]
fn a_broken_reference_to_a_body_example_refuses_the_document() {
    // th-1omlbi: as every other reference.
    let err = refused(
        r##"{"openapi": "3.0.0", "info": {}, "paths": {"/a": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"p": {"type": "string"}}}, "examples": {"e": {"$ref": "#/components/examples/A"}}}}}}}}, "components": {"examples": {"A": {"$ref": "#/components/examples/A"}}}}"##,
    );
    assert!(matches!(err, DocError::RefCycle { .. }), "{err:?}");
}

#[test]
fn a_schema_shared_by_many_operations_is_charged_each_time_it_is_read() {
    // One schema of 200,000 `allOf` members, read by 1,000 operations
    // through one reference each: 200,000,000 members looked at, refused at
    // the step limit (10,000,000) instead.
    let members = items(200_000, |_| "{}".to_owned());
    let paths = items(1000, |i| {
        format!(
            r##""/p{i}": {{"post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"$ref": "#/components/schemas/S"}}}}}}}}}}}}"##
        )
    });
    let text = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{{paths}}}, "components": {{"schemas": {{"S": {{"allOf": [{members}]}}}}}}}}"#
    );
    let started = std::time::Instant::now();
    assert_eq!(refused(&text), DocError::TooMuchWork { limit: 10_000_000 });
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(10), "took {took:?}");
    // The lists a reader searches are charged per item looked at: a shared
    // `required`, `enum` and `type` list, and the document's `consumes`.
    let limits = Limits {
        max_steps: 50_000,
        ..Limits::DEFAULT
    };
    let over = DocError::TooMuchWork { limit: 50_000 };
    let long = items(20_000, |i| format!(r#""n{i}""#));
    let nulls = items(20_000, |_| "null".to_owned());
    let shared = |schema: &str| {
        format!(
            r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{{}}}, "components": {{"schemas": {{"S": {schema}}}}}}}"#,
            items(10, |i| format!(
                r##""/p{i}": {{"get": {{"parameters": [{{"name": "q", "in": "query", "schema": {{"$ref": "#/components/schemas/S"}}}}]}}, "post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"$ref": "#/components/schemas/S"}}}}}}}}}}}}"##
            ))
        )
    };
    let required = shared(&format!(
        r#"{{"properties": {{"a": {{}}}}, "required": [{long}]}}"#
    ));
    let enumerated = shared(&format!(r#"{{"enum": [{nulls}, "x"]}}"#));
    let typed = shared(&format!(
        r#"{{"type": [{}]}}"#,
        items(20_000, |_| r#""null""#.to_owned())
    ));
    let consumes = format!(
        r#"{{"swagger": "2.0", "info": {{}}, "consumes": [{long}], "paths": {{{}}}}}"#,
        items(10, |i| format!(
            r#""/p{i}": {{"post": {{"parameters": [{{"name": "f", "in": "formData", "type": "string"}}]}}}}"#
        ))
    );
    for (what, text) in [
        ("required", required),
        ("enum", enumerated),
        ("type", typed),
        ("consumes", consumes),
    ] {
        assert_eq!(refused_with(&text, limits), over, "{what}");
        // Under the default limit the same documents are read.
        assert!(
            parse(text.as_bytes(), &Options::default()).is_ok(),
            "{what}"
        );
    }
}

#[test]
fn a_raw_query_is_read_pair_by_pair_and_only_when_there_is_no_structured_one() {
    // th-252yix round 2: one anchored request whose raw URL holds 500,000
    // query pairs, with a structured `query: []` that wins, and 61 aliases
    // of it. The raw query is never split: 62 operations merged into one,
    // no parameter, in about 17 ms here (the reader that split it made about
    // 31,000,000 pairs and took 1.3 s).
    let mut text = String::from(
        "info: {name: c}\nitem:\n  - &r\n    request:\n      url:\n        raw: 'https://a.test/?",
    );
    text.push_str(&"x&".repeat(500_000));
    text.push_str("'\n        query: []\n");
    for _ in 0..61 {
        text.push_str("  - *r\n");
    }
    assert!(text.len() < 1_100_000);
    let started = std::time::Instant::now();
    let doc = read(&text);
    let took = started.elapsed();
    assert_eq!(
        doc.operations.len(),
        1,
        "62 copies of one operation, merged"
    );
    assert_eq!(doc.operations[0].params.len(), 0);
    assert!(
        took < std::time::Duration::from_millis(300),
        "took {took:?} (debug build)"
    );

    // With no structured query the raw pairs are read in place, each counted
    // before anything of it is copied: refused at the 513th, not after
    // building 500,000.
    let mut raw = String::from("https://a.test/?");
    raw.push_str(&"x&".repeat(500_000));
    let text =
        format!(r#"{{"info": {{"name": "c"}}, "item": [{{"request": {{"url": "{raw}"}}}}]}}"#);
    let started = std::time::Instant::now();
    assert_eq!(refused(&text), DocError::TooManyParameters { limit: 512 });
    let took = started.elapsed();
    assert!(
        took < std::time::Duration::from_millis(300),
        "took {took:?} (debug build)"
    );
    // After the tree, the reader made only what 512 entries of `x` charge.
    let budget = budget::Budget::new(Limits::DEFAULT);
    let root = tree::json(&text, &budget).expect("json");
    let tree_bytes = budget.bytes();
    let options = Options::default();
    assert_eq!(
        postman::read(&root, &options, &budget).err(),
        Some(DocError::TooManyParameters { limit: 512 })
    );
    assert!(
        budget.bytes() - tree_bytes < 64 * 1024,
        "{} bytes made after the tree",
        budget.bytes() - tree_bytes
    );
}

#[test]
fn url_parts_paths_and_labels_are_bounded_as_they_are_read() {
    // A path of 300,000 segments: the template stops at its limit, no list
    // of segments is made, and the request is left out.
    let path = "/a".repeat(300_000);
    let doc = read(&format!(
        r#"{{"info": {{"name": "c"}}, "item": [{{"request": "https://a.test{path}"}}, {{"request": "https://a.test/ok"}}]}}"#
    ));
    assert_eq!(doc.operations.len(), 1);
    assert_eq!(doc.skipped, 1);
    // The same in OpenAPI.
    let doc = read(&format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "paths": {{"{path}": {{"get": {{}}}}, "/ok": {{"get": {{}}}}}}}}"#
    ));
    assert_eq!(doc.operations.len(), 1);
    // A URL given as parts: each part is charged as it is joined.
    let parts = items(30_000, |_| r#""h""#.to_owned());
    let text = format!(
        r#"{{"info": {{"name": "c"}}, "item": [{{"request": {{"url": {{"host": [{parts}], "path": ["x"]}}}}}}]}}"#
    );
    assert_eq!(
        refused_with(
            &text,
            Limits {
                max_steps: 10_000,
                ..Limits::DEFAULT
            }
        ),
        DocError::TooMuchWork { limit: 10_000 }
    );
    // Lists the readers search or keep are charged per entry: Postman
    // variables and items, GraphQL types, Swagger schemes, servers.
    let limits = Limits {
        max_steps: 10_000,
        ..Limits::DEFAULT
    };
    let over = DocError::TooMuchWork { limit: 10_000 };
    let postman_variables = format!(
        r#"{{"info": {{"name": "c"}}, "variable": [{}], "item": []}}"#,
        items(20_000, |i| format!(r#"{{"key": "v{i}", "value": "x"}}"#))
    );
    let postman_items = format!(
        r#"{{"info": {{"name": "c"}}, "item": [{}]}}"#,
        items(20_000, |_| "{}".to_owned())
    );
    let graphql_types = format!(
        r#"{{"__schema": {{"queryType": {{"name": "Q"}}, "types": [{}]}}}}"#,
        items(20_000, |i| format!(r#"{{"name": "T{i}"}}"#))
    );
    let schemes = format!(
        r#"{{"swagger": "2.0", "info": {{}}, "host": "a.test", "schemes": [{}], "paths": {{}}}}"#,
        items(20_000, |_| r#""ftp""#.to_owned())
    );
    let servers = format!(
        r#"{{"openapi": "3.0.0", "info": {{}}, "servers": [{}], "paths": {{"/a": {{"get": {{}}}}}}}}"#,
        items(20_000, |_| r#"{"url": "ftp://a.test/"}"#.to_owned())
    );
    for (what, text) in [
        ("postman variables", postman_variables),
        ("postman items", postman_items),
        ("graphql types", graphql_types),
        ("swagger schemes", schemes),
        ("openapi servers", servers),
    ] {
        assert_eq!(refused_with(&text, limits), over, "{what}");
    }
    // A label copies at most its limit, however long the text.
    let long = "t".repeat((1 << 20) - 16);
    let doc = read(&format!(
        r#"{{"openapi": "3.0.0", "info": {{"title": "  {long}"}}, "paths": {{}}}}"#
    ));
    assert_eq!(doc.title.as_deref().map(str::len), Some(MAX_LABEL));
}

/// The raw texts and languages a Postman body can declare a body with
/// whatever it holds (review cr-nxbzl8, th-1y8lys), and the media type
/// each stores: (path, `body` object, media).
const DECLARED_POSTMAN_BODIES: [(&str, &str, &str); 20] = [
    (
        "/raw-xml",
        r#"{"mode": "raw", "raw": "<charge/>", "options": {"raw": {"language": "xml"}}}"#,
        "application/xml",
    ),
    (
        "/raw-text",
        r#"{"mode": "raw", "raw": "amount 5"}"#,
        "text/plain",
    ),
    (
        "/space-xml",
        r#"{"mode": "raw", "raw": " ", "options": {"raw": {"language": "xml"}}}"#,
        "application/xml",
    ),
    (
        "/space-json",
        r#"{"mode": "raw", "raw": " ", "options": {"raw": {"language": "json"}}}"#,
        "application/json",
    ),
    (
        "/space-none",
        r#"{"mode": "raw", "raw": " "}"#,
        "text/plain",
    ),
    (
        "/empty-xml",
        r#"{"mode": "raw", "raw": "", "options": {"raw": {"language": "xml"}}}"#,
        "application/xml",
    ),
    (
        "/empty-json",
        r#"{"mode": "raw", "raw": "", "options": {"raw": {"language": "json"}}}"#,
        "application/json",
    ),
    ("/empty-none", r#"{"mode": "raw", "raw": ""}"#, "text/plain"),
    (
        "/missing-xml",
        r#"{"mode": "raw", "options": {"raw": {"language": "xml"}}}"#,
        "application/xml",
    ),
    (
        "/missing-json",
        r#"{"mode": "raw", "options": {"raw": {"language": "json"}}}"#,
        "application/json",
    ),
    ("/missing-none", r#"{"mode": "raw"}"#, "text/plain"),
    (
        "/no-pairs",
        r#"{"mode": "urlencoded", "urlencoded": []}"#,
        "application/x-www-form-urlencoded",
    ),
    (
        "/no-parts",
        r#"{"mode": "formdata", "formdata": []}"#,
        "multipart/form-data",
    ),
    ("/file", r#"{"mode": "file", "file": {}}"#, UNNAMED_MEDIA),
    // Round 3 (the lead's rule): presence alone declares a body.
    ("/modeless-raw", r#"{"raw": " "}"#, UNNAMED_MEDIA),
    ("/empty-object", "{}", UNNAMED_MEDIA),
    (
        "/modeless-pairs",
        r#"{"urlencoded": [{"key": "a", "value": "1"}]}"#,
        UNNAMED_MEDIA,
    ),
    (
        "/modeless-parts",
        r#"{"formdata": [{"key": "a", "value": "1"}]}"#,
        UNNAMED_MEDIA,
    ),
    ("/bogus-mode", r#"{"mode": "bogus"}"#, UNNAMED_MEDIA),
    (
        "/disabled",
        r#"{"disabled": true, "mode": "raw", "raw": "x"}"#,
        "text/plain",
    ),
];

/// A collection of one POST per [`DECLARED_POSTMAN_BODIES`] row on `base`.
fn declared_postman_bodies(base: &str) -> String {
    let items: Vec<String> = DECLARED_POSTMAN_BODIES
        .iter()
        .map(|(path, body, _)| {
            format!(r#"{{"request": {{"method": "POST", "url": "{base}{path}", "body": {body}}}}}"#)
        })
        .collect();
    format!(
        r#"{{"info": {{"name": "declared", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"}}, "item": [{}]}}"#,
        items.join(",")
    )
}

#[test]
fn a_postman_body_with_a_mode_always_stores_its_media_type() {
    // bn-35go (review cr-nxbzl8): the body is declared whatever its text,
    // so a crawl that cannot build it skips the request rather than
    // sending it bodyless. No field is made from an empty or blank body.
    let doc = read(&declared_postman_bodies("https://a.test"));
    for (path, _, media) in DECLARED_POSTMAN_BODIES {
        let op = op(&doc, "POST", path);
        assert_eq!(op.content_type.as_deref(), Some(media), "{path}");
        assert!(
            op.params.iter().all(|p| p.location != Location::Body),
            "{path}: {:?}",
            op.params
        );
    }
    // The Content-Type header comes first; only a missing `body` member,
    // or a null one, declares none.
    let doc = read(
        r#"{
  "info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
  "item": [
    {"request": {"method": "POST", "url": "https://a.test/header",
                 "header": [{"key": "Content-Type", "value": "application/soap+xml"}],
                 "body": {"mode": "raw", "raw": "", "options": {"raw": {"language": "json"}}}}},
    {"request": {"method": "POST", "url": "https://a.test/null", "body": null}},
    {"request": {"method": "POST", "url": "https://a.test/none"}}
  ]
}"#,
    );
    let media = |path: &str| op(&doc, "POST", path).content_type.clone();
    assert_eq!(media("/header").as_deref(), Some("application/soap+xml"));
    assert_eq!(media("/null"), None);
    assert_eq!(media("/none"), None);
}

#[test]
fn an_openapi_or_swagger_body_with_nothing_in_it_is_still_declared() {
    // bn-35go (review cr-nxbzl8): an empty `content`, no `content`, a body
    // behind an external reference, a Swagger body with no schema.
    let doc = read(
        r#"{
  "openapi": "3.0.3", "info": {"title": "t", "version": "1"},
  "servers": [{"url": "https://a.test"}],
  "paths": {
    "/empty-content": {"post": {"requestBody": {"required": true, "content": {}}}},
    "/no-content": {"put": {"requestBody": {"required": true}}},
    "/external": {"patch": {"requestBody": {"$ref": "other.yaml#/components/requestBodies/X"}}},
    "/none": {"post": {}},
    "/null": {"post": {"requestBody": null}},
    "/bare": {"post": {"requestBody": {}}}
  }
}"#,
    );
    let media = |method: &str, path: &str| op(&doc, method, path).content_type.clone();
    assert_eq!(
        media("POST", "/empty-content").as_deref(),
        Some(UNNAMED_MEDIA)
    );
    assert_eq!(media("PUT", "/no-content").as_deref(), Some(UNNAMED_MEDIA));
    assert_eq!(media("PATCH", "/external").as_deref(), Some(UNNAMED_MEDIA));
    assert_eq!(media("POST", "/none"), None);
    assert_eq!(media("POST", "/null"), None);
    assert_eq!(media("POST", "/bare").as_deref(), Some(UNNAMED_MEDIA));
    let doc = read(
        r#"{
  "swagger": "2.0", "info": {"title": "t", "version": "1"},
  "host": "a.test", "schemes": ["https"],
  "paths": {"/body": {"post": {"parameters": [{"name": "b", "in": "body"}]}}}
}"#,
    );
    assert_eq!(
        op(&doc, "POST", "/body").content_type.as_deref(),
        Some("application/json")
    );
}
