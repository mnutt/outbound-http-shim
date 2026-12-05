// No credential or HTTP request: compare TLS handshakes with and without SNI.
const tls = require('tls');
async function probe(servername) {
  return new Promise(resolve=>{
    const s=tls.connect({host:'api.openai.com',port:443,...(servername?{servername}: {})},()=>{resolve({sni:!!servername,authorized:s.authorized});s.destroy();});
    s.setTimeout(10000,()=>{resolve({sni:!!servername,error:'TIMEOUT'});s.destroy();});
    s.on('error',e=>resolve({sni:!!servername,error:e.code}));
  });
}
(async()=>console.log(JSON.stringify(await Promise.all([probe(null),probe('api.openai.com')]),null,2)))();
