import { readFileSync } from 'node:fs';
import { createSecureServer } from 'node:http2';

const [key, cert] = process.argv.slice(2);
const body = Buffer.from('hello from the benchmark\n');
let reportedProtocolMismatch = false;
const server = createSecureServer(
  {
    key: readFileSync(key),
    cert: readFileSync(cert),
    allowHTTP1: true,
    settings: { maxConcurrentStreams: 100 },
  },
  (req, res) => {
    // Each request supplies the expected origin protocol. A mismatch fails
    // the load run via its status counts.
    const url = new URL(req.url, 'https://127.0.0.1');
    const valid =
      url.pathname === '/hello' &&
      req.httpVersion === url.searchParams.get('upstream');
    if (!valid && !reportedProtocolMismatch) {
      console.error(
        `Origin received ${req.method} ${req.url} over HTTP/${req.httpVersion}`,
      );
      reportedProtocolMismatch = true;
    }
    res.writeHead(valid ? 200 : 400, {
      'content-type': 'text/plain',
      'content-length': body.byteLength,
    });
    res.end(body);
  },
);
server.listen(0, '127.0.0.1', () => {
  process.stdout.write(`https://127.0.0.1:${server.address().port}\n`);
});
