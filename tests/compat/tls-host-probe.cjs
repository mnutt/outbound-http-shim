const tls = require('tls');
(async()=>{
 for(const host of process.argv.slice(2)) {
  console.log(await new Promise(resolve=>{
   const s=tls.connect({host,port:443},()=>{resolve({host,authorized:s.authorized});s.destroy();});
   s.setTimeout(10000,()=>{resolve({host,error:'TIMEOUT'});s.destroy();});
   s.on('error',e=>resolve({host,error:e.code}));
  }));
 }
})();
