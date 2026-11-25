# Capture and intercept

Create a project and start the proxy using `teapot guide start` and `teapot guide capture`.
The capture guide covers the CA, browser, proxy modes and stopping the listener.
Captured flows can be listed, inspected, exported and replayed; `teapot guide inspect`
and `teapot guide replay` show the workflow.

Use `teapot guide intercept` to pause, edit, forward or drop HTTP requests.
`teapot guide rules` covers automatic rewrites. Scope controls where teapot may
send or edit traffic. A hallpass pass records the owner's approved addresses,
time and budgets; Linux playpen enforcement constrains network access when it
can enforce the pass. Review `teapot guide limits` before testing, and read the
reported enforcement state rather than assuming every configuration is enforced.
