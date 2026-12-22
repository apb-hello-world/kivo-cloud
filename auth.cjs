const opaque=require('./opaque.cjs');
async function main(){
  await opaque.ready;
  const {method,params}=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
  const result=opaque.server[method](params);
  process.stdout.write(JSON.stringify(method==='finishLogin'?true:result));
}
main().catch(()=>process.exitCode=1);
