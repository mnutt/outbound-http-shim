// Run inside the isolated v310 VM. Select the gateway provider base
// URL /complete/v1, /truncate/v1, or /hold/v1. No provider credentials are used.
const https = require('https');
const fs = require('fs');

const events = [
  {type: 'response.created', response: {model: 'fixture'}},
  {type: 'response.content_part.added', output_index: 0, content_index: 0, part: {type: 'output_text'}},
  {type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'hello'},
  {type: 'response.content_part.done', output_index: 0, content_index: 0},
  {type: 'response.completed', response: {model: 'fixture', usage: {input_tokens: 1, output_tokens: 1}}},
].map(event => 'data: ' + JSON.stringify(event) + '\n\n');

function handle(request, response) {
  const match = /^\/(complete|truncate|hold)\/v1\/responses$/.exec(request.url);
  request.resume();
  if (request.method !== 'POST' || !match) {
    response.writeHead(404).end();
    return;
  }
  const mode = match[1];
  response.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Content-Length': Buffer.byteLength(events.join('')),
  });
  response.write(events.slice(0, 3).join(''));
  const timer = setTimeout(() => {
    if (mode === 'truncate') response.destroy();
    else response.end(events.slice(3).join(''));
  }, mode === 'hold' ? 20000 : 300);
  response.on('close', () => clearTimeout(timer));
}
module.exports = handle;
if (require.main === module) {
  const [cert, key] = process.argv.slice(2);
  https.createServer({cert: fs.readFileSync(cert), key: fs.readFileSync(key)}, handle)
    .listen(18443, '127.0.0.1', () => console.log('Fixture listening on guest loopback:18443'));
}
