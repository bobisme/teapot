// http_server.mjs PEM TLSv1.2|TLSv1.3 h2|http/1.1
//
// Answers every request with its protocol, its method and the size of its body,
// then 300,000 bytes: more than the windows of either side.
import { readFileSync } from "node:fs";
import { createSecureServer } from "node:http2";
import { createServer } from "node:https";

const [pem, version, protocol] = process.argv.slice(2);
const both = readFileSync(pem);
const options = {
  key: both,
  cert: both,
  minVersion: version,
  maxVersion: version,
  ALPNProtocols: [protocol],
};
const answer = (request, response) => {
  let size = 0;
  request.on("data", (data) => (size += data.length));
  request.on("end", () => {
    const line = `${request.httpVersion} ${request.method} ${size}\n`;
    response.setHeader("content-length", line.length + 300000);
    response.end(line + "x".repeat(300000));
  });
};
const server =
  protocol === "h2" ? createSecureServer(options, answer) : createServer(options, answer);
server.listen(0, "127.0.0.1", () => console.log(`ACCEPT 127.0.0.1:${server.address().port}`));
