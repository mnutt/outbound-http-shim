// Interactive browser harness for the isolated development server only.
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || '/home/michael/p/personal/blender-maker/node_modules/playwright');
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM || '/usr/bin/chromium',headless:true,args:['--no-sandbox','--host-resolver-rules=MAP *.local.sandstorm.io 127.0.0.1, MAP local.sandstorm.io 127.0.0.1']});
 const context=await browser.newContext({viewport:{width:1400,height:1000}});
 const page=await context.newPage();
 page.setDefaultTimeout(15000);
 page.on('pageerror',e=>console.log('PAGE ERROR:', e.message));
 console.log('READY');
 const rl=require('node:readline').createInterface({input:process.stdin});
 for await(const line of rl){try{console.log(await eval('(async()=>{'+line+'})()'));}catch(e){console.log('ERROR',e.message);}}
 await browser.close();
})();
