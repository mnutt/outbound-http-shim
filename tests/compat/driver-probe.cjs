// Exercise the unmodified v310 driver classes with real local TCP/TLS sockets.
// Framework mocks replace registration/persistence only; this is not a supervisor test.
const fs = require('fs');
const vm = require('vm');
const net = require('net');
const tls = require('tls');
const assert = require('assert');
const path = require('path');
const source = fs.readFileSync(path.join(__dirname, 'ip-v310.js'), 'utf8')
  .replace(/^import .*;\r?\n/gm, '') + '\nthis.Network = IpNetworkImpl;';
const context = {Meteor:{startup(){}}, PersistentImpl:class {}, Net:net, Tls:tls,
  Dgram:require('dgram'), Capnp:{importSystem(){return {}}}, Buffer, Promise, console};
vm.runInNewContext(source,context);
const {Network} = context;
const certDir = process.argv[2];
function listen(server, host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, () => resolve(server.address().port));
  });
}
async function connect(network,host,port) {
  return network.getRemoteHostByName(host).host.getTcpPort(port).port.connect({write(){},done(){}});
}
(async()=>{
  const results = {node:process.version, source:'v310 commit 5c7c29c16', tests:{}};
  const sockets = new Set();
  const tcp = net.createServer(socket=>{sockets.add(socket);socket.on('close',()=>sockets.delete(socket));});
  const port = await listen(tcp);
  const plain = new Network(null,null,false);
  const connection = await connect(plain,'127.0.0.1',port);
  results.tests.loopbackAllowed = true;
  results.tests.writeReturnsNoBackpressurePromise = connection.upstream.write(Buffer.alloc(1)) === undefined;
  connection.upstream.done();
  // Loopback listeners isolate this driver test from external routing. Force a
  // failure if Node attempts hostname resolution for either address family.
  const numericContext = {...context, Net: {connect(options, cb) {
    return net.connect({...options, lookup() { throw new Error('unexpected DNS lookup'); }}, cb);
  }}};
  vm.runInNewContext(source, numericContext);
  const numericNetwork = new numericContext.Network(null, null, false);
  for (const host of ['127.0.0.1', '::1']) {
    const listener = net.createServer(socket => socket.end());
    const number = await listen(listener, host);
    try {
      const channel = await connect(numericNetwork, host, number);
      channel.upstream.done();
    } finally {
      listener.close();
    }
  }
  results.tests.numericIpv4AndIpv6SkipLookup = true;
  // A paused TCP receiver lets us observe whether the driver propagates
  // Node's writable high-water mark back to the RPC caller.
  const slowServer = net.createServer(socket => {
    socket.pause();
    sockets.add(socket);
  });
  const slowPort = await listen(slowServer);
  const slow = await connect(plain, '127.0.0.1', slowPort);
  const socket = slow.upstream.connection;
  const chunk = Buffer.alloc(64 * 1024);
  const write = socket.write;
  let needsDrain = false;
  socket.write = function (...args) {
    const accepted = write.apply(this, args);
    needsDrain = !accepted;
    return accepted;
  };
  let offered = 0;
  try {
    while (socket.writableLength === 0 && offered < 8 * 1024 * 1024) {
      assert.strictEqual(slow.upstream.write(chunk), undefined);
      offered += chunk.length;
    }
    assert(needsDrain && socket.writableLength > 0);
    results.tests.slowReceiver = {offered, queued: socket.writableLength,
      acknowledgedWhileDrainPending: true};
  } finally {
    socket.destroy();
    slowServer.close();
  }
  const observedSni = [];
  const server = tls.createServer({key:fs.readFileSync(certDir+'/server.key'),cert:fs.readFileSync(certDir+'/server.crt')},socket=>{
    observedSni.push(socket.servername || null); sockets.add(socket); socket.on('close',()=>sockets.delete(socket));
  });
  const tlsPort = await listen(server);
  const secure = new Network(null,null,true);
  const good = await connect(secure,'localhost',tlsPort);
  good.upstream.done();
  results.tests.validTrustedHostnameAccepted = true;
  try {await connect(secure,'127.0.0.1',tlsPort);results.tests.wrongHostnameRejected=false;}
  catch(e){results.tests.wrongHostnameRejected=true;results.hostnameError=e.code;}
  await new Promise(resolve=>setTimeout(resolve,50));
  results.tests.sniSent = observedSni.some(Boolean);
  results.observedSni = observedSni;
  // Verify actual driver dispatch calls done even if Node reports an errored close.
  const callbacks = {};
  const fake = {write(){},on(event,fn){callbacks[event]=fn;return this;}};
  let done = false;
  const mock = {...context,Net:{connect(options,callback){queueMicrotask(callback);return fake;}}};
  vm.runInNewContext(source,mock);
  await new mock.Network(null,null,false).getRemoteHostByName('example.test').host.getTcpPort(80).port.connect({write(){},done(){done=true;}});
  callbacks.close(true);
  results.tests.erroredCloseCallsDone = done;
  assert(results.tests.loopbackAllowed);
  assert(results.tests.validTrustedHostnameAccepted);
  assert(results.tests.wrongHostnameRejected);
  for(const socket of sockets)socket.destroy();
  tcp.close();server.close();
  console.log(JSON.stringify(results,null,2));
})().catch(e=>{console.error(e);process.exitCode=1;});
