import fs from 'node:fs'
import path from 'node:path'
import {homedir} from 'node:os'
import {fileURLToPath} from 'node:url'
import {createHash, randomUUID} from 'node:crypto'
import {spawn} from 'node:child_process'
import {createInterface} from 'node:readline'
const self=fileURLToPath(import.meta.url)
const root=path.join(homedir(),'.sky-native-4.9.2')
const binary=path.join(root,'bin/sky-rs')
const pin='11601f4968bca74dc3493f3cf039e3ce92d29205717a9a8ff5d7f1873f27056e'
const hash=s=>createHash('sha256').update(s).digest('hex')
const read=f=>JSON.parse(fs.readFileSync(f,'utf8'))
const sha=f=>hash(fs.readFileSync(f))
const file=(dir,id)=>path.join(dir,hash(id)+'.json')
function policy(cwd){
  const dir=path.join(root,'policies')
  const found=[]
  for(const name of fs.readdirSync(dir)){
    if(!/^[0-9a-f]{64}\.json$/.test(name))continue
    const f=path.join(dir,name), stat=fs.lstatSync(f)
    if(!stat.isFile()||stat.uid!==process.getuid()||(stat.mode&0o022)||sha(f)+'.json'!==name)continue
    const p=read(f)
    if(p.project===cwd && p.installation===root && p.engine==='native_macos' &&
      p.allow_apply===false && p.nested_workers===false && p.max_jobs===1 && p.max_parallel===1 &&
      p.max_context_bytes===32000 && p.write?.length===1 && p.create?.length===0 &&
      p.scoped_inputs?.length && p.checks?.length && p.config_sha256===sha(path.join(root,'config.json')) &&
      p.engine_sha256===sha(path.join(root,'runtime/engine.json')))found.push({p,f,digest:name.slice(0,64)})
  }
  if(found.length!==1||sha(binary)!==pin)throw Error('policy')
  const config=read(path.join(root,'config.json'))
  const model=found[0].p.model||config.model
  if(!/^[a-zA-Z0-9._-]{1,64}$/.test(model))throw Error('model')
  return {...found[0],model}
}
// Forward unmodified stdio. Retain only RPC ids, tool names and status.
export function tracker(update){
  const ids=new Map(), active=new Set()
  let ready=false,failed=false
  return (input,m)=>{
    if(m.id==null)return
    if(input){
      const tool=m.method==='tools/call'?m.params?.name:m.method
      if(!['tools/list','sky_run','sky_result','sky_status','sky_cancel'].includes(tool))return
      ids.set(m.id,tool)
      if(tool==='sky_run'){active.add(m.id);update(ready,'request')}
    }else if(ids.has(m.id)){
      const tool=ids.get(m.id);ids.delete(m.id)
      if(tool==='tools/list'){
        ready=['sky_policy','sky_run'].every(k=>m.result?.tools?.some(t=>t.name===k))
        update(ready,ready?'idle':'error');return
      }
      active.delete(m.id)
      let state
      try{state=JSON.parse(m.result.content[0].text).state}catch{}
      failed=!!(m.error||m.result?.isError)
      update(ready,failed?'error':state==='SUCCEEDED'?'review':state==='FAILED'?'error':
        state==='CANCELLED'?'cancelled':active.size?'request':'idle')
    }
  }
}
function bridge([dir,id,nonce,digest]){
  const dest=file(dir,id)
  const meta=read(dest)
  if(meta.nonce!==nonce||meta.digest!==digest||sha(binary)!==pin)throw Error('Invalid launch')
  const child=spawn(binary,['serve','--standalone','--policy',path.join(root,'policies',digest+'.json'),'--policy-sha256',digest],
    {env:{HOME:homedir(),PATH:'/usr/bin:/bin:/usr/sbin:/sbin',LANG:'en_US.UTF-8',TMPDIR:process.env.TMPDIR||'/tmp'},stdio:['pipe','pipe','inherit']})
  function sync(){
    try{if(read(dest).nonce===nonce)fs.writeFileSync(dest,JSON.stringify({...meta,at:Date.now()}),{mode:0o600})}catch{}
  }
  const tick=setInterval(sync,2000)
  const observe=tracker((ready,activity)=>{Object.assign(meta,{ready,activity});sync()})
  for(const [stream,input] of [[process.stdin,true],[child.stdout,false]]){
    createInterface({input:stream}).on('line',line=>{try{observe(input,JSON.parse(line))}catch{}})
  }
  process.stdin.pipe(child.stdin);child.stdout.pipe(process.stdout)
  child.stdin.on('error',()=>{})
  child.on('error',()=>{meta.activity='error';sync()})
  child.on('close',code=>{
    clearInterval(tick);meta.ready=false;meta.activity=code?'error':'closed';sync();process.exit(code||0)
  })
  for(const sig of ['SIGINT','SIGTERM'])process.on(sig,()=>child.kill(sig))
}

export function prepare({provider,role,environment,cwd,sessionId,options},dir){
  if(provider!=='codex'||role!=='agent'||environment||!path.isAbsolute(cwd)||!sessionId)
    return {refuse:{reason:'Только локальный ведущий Codex'}}
  const mode=options.mode, nonce=randomUUID()
  const cfg=['features.multi_agent=false','features.multi_agent_v2=false','agents.enabled=false']
  const meta={mode,nonce,at:Date.now(),ready:false,activity:'starting'}
  if(mode==='sky'){
    const {model,digest}=policy(cwd)
    Object.assign(meta,{model,digest})
    const argv=[self,'bridge',dir,sessionId,nonce,digest]
    cfg.push('mcp_servers.sky.command='+JSON.stringify(process.execPath),
      'mcp_servers.sky.args='+JSON.stringify(argv),
      'mcp_servers.sky.enabled=true','mcp_servers.sky.env={ELECTRON_RUN_AS_NODE="1"}',
      'mcp_servers.sky.env_vars=[]','mcp_servers.sky.tool_timeout_sec=720',
      'mcp_servers.sky.startup_timeout_sec=20',
      'mcp_servers.sky.enabled_tools=["sky_policy","sky_run","sky_result","sky_status","sky_cancel"]')
  }else if(mode==='solo')cfg.push('mcp_servers.sky.command="/usr/bin/false"','mcp_servers.sky.enabled=false')
  else throw Error('mode')
  fs.writeFileSync(file(dir,sessionId),JSON.stringify(meta),{mode:0o600})
  return {env:{WS_SKY_PANEL:mode},args:cfg.flatMap(x=>['-c',x])}
}
export function status(dir,id){
  const badge=(text,tooltip,tone='neutral')=>({text:text.slice(0,24),tooltip:tooltip.slice(0,200),tone})
  let m
  try{m=read(file(dir,id))}catch{return badge('Sky · ?','Карточка открыта без панели. Выбери режим в меню.')}
  if(m.mode==='solo')return badge('Sky OFF','Solo · Sky выключен для этой карточки')
  const model=m.model
  if(m.activity==='closed'||m.activity==='error'&&!m.ready)return badge('Sky · нет связи',model,'error')
  if(Date.now()-m.at>8000)return badge('Sky · нет сигнала',model+' · проверь /mcp','warn')
  if(!m.ready)return badge('Sky · подключение',model)
  let state=m.activity
  // Job directories belong to the fixed policy, possibly shared by multiple cards.
  if(/^[a-f0-9]{64}$/.test(m.digest)){
    const base=path.join(root,'runs','agent-'+m.digest.slice(0,24))
    try{
      const jobs=fs.readdirSync(base).filter(k=>/^job-[0-9-]+$/.test(k)).sort()
      if(jobs.length){
        const job=path.join(base,jobs.at(-1))
        if(fs.existsSync(path.join(job,'FINAL.json'))){
          const end=read(path.join(job,'FINAL.json')).state
          state=end==='SUCCEEDED'?'review':end==='FAILED'?'error':'stopped'
        }else if(fs.existsSync(path.join(job,'WORKER.ready'))){
          const recent=fs.statSync(path.join(job,'status.json')).mtimeMs
          state=Date.now()-recent<30000?'working':'pending'
        }
      }
    }catch{}
  }
  const label=({review:'Готово',request:'Запрос',working:'Работа',error:'Ошибка',cancelled:'Отмена',pending:'Ожидание',stopped:'Стоп'})[state]||'ON'
  return badge('Sky '+label+' · '+model,'MCP подключён · worker '+model+' · задание политики: '+state,state==='error'?'error':'info')
}
function serve(){
  let dir,seq=0,timer
  const cards=new Set(),last=new Map(),pending=new Map(),busy=new Set()
  const emit=v=>process.stdout.write(JSON.stringify({jsonrpc:'2.0',...v})+'\n')
  function host(method,params){
    return new Promise((resolve,reject)=>{
      const id=++seq
      const timeout=setTimeout(()=>{pending.delete(id);reject(Error('timeout'))},7000)
      pending.set(id,v=>{clearTimeout(timeout);v.error?reject(Error('host')):resolve(v.result)})
      emit({id,method,params})
    })
  }
  async function refresh(id){
    if(!dir||!cards.has(id))return
    const badge=status(dir,id), key=JSON.stringify(badge)
    if(last.get(id)===key)return
    last.set(id,key)
    try{await host('cards.setBadge',{sessionId:id,badge})}catch{last.delete(id)}
  }
  const eligible=s=>s?.provider==='codex'&&s.role==='agent'&&!s.environment
  function event({type,session:s}){
    if(!eligible(s))return
    if(['closed','exited'].includes(type)||s.exitCode!=null){
      cards.delete(s.id);last.delete(s.id)
      if(type==='exited')host('cards.setBadge',{sessionId:s.id,badge:null}).catch(()=>{})
    }else{cards.add(s.id);refresh(s.id)}
  }
  async function handle(method,p){
    if(method==='canvastty.initialize'){
      dir=p.dataDir
      timer=setInterval(()=>{for(const id of cards)refresh(id)},1500)
      const r=await host('sessions.subscribe',{})
      for(const session of r.sessions)event({session})
    }else if(method==='canvastty.shutdown'){clearInterval(timer);process.exit(0)}
    else if(method==='canvastty.sessions.event')event(p)
    else if(method==='canvastty.launch.prepare'){
      if(!p.chosen)return null
      try{return prepare(p,dir)}catch{return {refuse:{reason:'Проверь Sky 4.9.2 и единственную политику этой папки с лимитами 1/1/32000.'}}}
    }else if(method==='canvastty.cards.invoke'){
      const {session:s,sessionId:id,actionId:action}=p
      if(!eligible(s)||s.id!==id)throw Error('card')
      const current=status(dir,id)
      if(action==='status')return {message:current.tooltip,tone:current.tone}
      if(!['enable','disable'].includes(action)||busy.has(id))throw Error('action')
      busy.add(id)
      try{
        const mode=action==='enable'?'sky':'solo'
        const cwd=s.workingDirectory||s.cwd
        if(mode==='sky'){
          try{policy(cwd)}catch{return {message:'Нет единственной проверенной политики Sky для этой папки.',tone:'warn'}}
        }
        await host('sessions.create',{provider:'codex',cwd,profile:'acceptEdits',title:mode==='sky'?'Codex · Sky':'Codex · Solo',launchOptions:{'sky-panel':{mode}}})
        return {message:'Открыта новая карточка '+mode+'. Текущая сессия и её задания сохранены.',tone:'info'}
      }finally{busy.delete(id)}
    }else throw Error('unknown')
  }
  createInterface({input:process.stdin}).on('line',line=>{
    let v
    try{v=JSON.parse(line)}catch{return}
    if(!v.method){const cb=pending.get(v.id);pending.delete(v.id);cb?.(v);return}
    handle(v.method,v.params||{}).then(result=>{if(v.id!=null)emit({id:v.id,result:result??null})})
      .catch(()=>{if(v.id!=null)emit({id:v.id,error:{code:-32000,message:'Sky Panel: запрос отклонён'}})})
  }).on('close',()=>process.exit(0))
}
if(process.argv[1]&&path.resolve(process.argv[1])===self){
  if(process.argv[2]==='bridge')bridge(process.argv.slice(3))
  else serve()
}
