# Sessions, macros and authorization

Capture and check an identity before using it in a comparison. Sessions hold
cookies and credentials in the project database. Macros model sequences and
refer to secrets by name. Compare responses across named sessions and anonymous
access, then review the differences against the application's access policy.

```sh
teapot guide sessions
teapot guide macros
teapot guide authz
```

See [Crawl](crawl.md) for authenticated discovery.
