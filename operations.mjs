import {open,realpath} from 'node:fs/promises';
import {constants} from 'node:fs';
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
const configured=JSON.parse(process.env.WATCH_FILES||'[]');
if(!Array.isArray(configured)||configured.length>32||configured.some(path=>typeof path!=='string')) throw Error('WATCH_FILES must be a list of up to 32 file paths.');
const paths=[...new Set(configured.map(path=>resolve(path)))];
const maxBytes=10*1024*1024;
let running=false;
async function inspect(path){
  let handle;
  try {
    if(await realpath(path)!==path) return {status:'Symlink path'};
    handle=await open(path,constants.O_RDONLY|constants.O_NONBLOCK|(constants.O_NOFOLLOW||0));
    const stat=await handle.stat();
    if(!stat.isFile()||stat.size>maxBytes)return {status:'Unsupported file'};
    const buffer=Buffer.alloc(65536);
    const hash=createHash('sha256');
    let total=0;
    while(true){
      const {bytesRead}=await handle.read(buffer,0,buffer.length,null);
      if(!bytesRead)break;
      total+=bytesRead;
      if(total>maxBytes)return {status:'Unsupported file'};
      hash.update(buffer.subarray(0,bytesRead));
    }
    const after=await handle.stat();
    if(after.mtimeMs!==stat.mtimeMs||after.size!==stat.size)return {status:'Unstable file'};
    return {status:'Present',hash:hash.digest('hex')};
  } catch(error) {return {status:error.code==='ENOENT'?'Missing':'Unreadable'};}
  finally {await handle?.close();}
}
async function run(context, mode){
  const {name,role,fail,records,insert,audit,db}=context;
  if(role!=='admin') fail('Administrator access required',403);
  if(!paths.length)fail('Configure WATCH_FILES on the server first');
  if(running)fail('An integrity operation is already running',409);
  running=true;
  try {
    const baselines=new Map(records('baselines',name).filter(row=>!row.sample).map(row=>[row.data.File,row.data['SHA-256']]));
    const previous=new Map();
    for(const row of records('integrity-state',name).reverse())previous.set(row.data.File,row.data.Status);
    const results=[];
    for(const file of paths){
      if(mode==='baseline'&&baselines.has(file))continue;
      const info=await inspect(file);
      const status=info.hash ? (!baselines.has(file)?'No baseline':info.hash===baselines.get(file)?'Verified':'Modified'):info.status;
      results.push({file,info,status});
    }
    const now=new Date().toISOString();
    db.exec('BEGIN IMMEDIATE');
    try {
      let changes=0;
      for(const {file,info,status} of results){
        if(mode==='baseline'&&info.hash){insert('baselines',name,{File:file,'SHA-256':info.hash,Time:now});changes++;}
        if(mode==='scan'&&status!==previous.get(file)){
          insert('integrity-state',name,{File:file,Status:status});
          if(status!=='Verified'){insert('alerts',name,{File:file,Status:status,Time:now,...(info.hash ? {'Observed SHA-256':info.hash} : {})});changes++;}
        }
      }
      audit(name,mode==='baseline'?'Baseline':'Scan',results.length+' checked, '+changes+' records added');
      db.exec('COMMIT');
      return {message:results.length+' checked, '+changes+' records added'};
    } catch(error){db.exec('ROLLBACK');throw error;}
  } finally {running=false;}
}
export const actions={baseline:ctx=>run(ctx,'baseline'),scan:ctx=>run(ctx,'scan')};
