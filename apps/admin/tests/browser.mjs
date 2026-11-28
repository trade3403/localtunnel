import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { randomBytes } from 'node:crypto'
import { chromium } from 'playwright'
import http from 'node:http'
const exe=resolve(process.argv[2])
const evidence=resolve(process.argv[3])
const root=await mkdtemp(join(tmpdir(),'localtunnel-admin-'))
const password=randomBytes(24).toString('hex')
let server,frontend,browser,fixture,nginx,worker
let apiPort, page
let runtimePath, requestId, adminBearer
let fixtureInfo
let stage='initialize'
const report={}
const wait=ms=>new Promise(r=>setTimeout(r,ms))
async function close(p){
  if(!p||p.exitCode!==null)return
  p.kill('SIGTERM')
  for(let i=0;i<50&&p.exitCode===null;i++)await wait(100)
  if(p.exitCode===null)p.kill('SIGKILL')
}
try{
  assert.equal(spawnSync(exe,['--init-admin',root],{input:JSON.stringify({username:'operator',password}),timeout:20000}).status,0)
  const node=spawnSync(exe,['--add-node',root,'Local relay'],{timeout:20000,encoding:'utf8'})
  assert.equal(node.status,0)
  const localNode=node.stdout.trim()
  assert.match(localNode,/^[a-f0-9]{32}$/)
  assert.equal(spawnSync(exe,['--set-node-policy',root,localNode,'1','12','test-east','active'],{timeout:20000}).status,0)
  // Real SQLite fixtures to exercise server cursor boundaries without
  // manufacturing fake HTTP responses. The real CLI-created node sorts first.
  const seed=spawnSync('python3',['-c',`import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db:
    db.executemany("INSERT INTO nodes(id,name) VALUES (?,?)",[(f'z{i:03d}',f'Pagination fixture {i:03d}') for i in range(101)])
`,join(root,'control.sqlite3')],{timeout:20000})
  assert.equal(seed.status,0)
  fixture=spawn('python3',['tests/runtime_fixture.py',root],{stdio:['pipe','pipe','ignore']})
  fixtureInfo=await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(new Error('runtime fixture startup timeout')),120000)
    let buffer=''
    fixture.stdout.on('data',b=>{
      buffer+=b
      const i=buffer.indexOf('\n')
      if(i>=0){clearTimeout(timer);try{resolve(JSON.parse(buffer.slice(0,i)))}catch{reject(new Error('invalid fixture output'))}}
    })
    fixture.once('exit',()=>{clearTimeout(timer);reject(new Error('runtime fixture exited'))})
  })
  server=spawn(exe,[root,'0'],{stdio:['ignore','pipe','ignore'],env:{...process.env,LOCALTUNNEL_DNS_RESOLVER:fixtureInfo.dns}})
  apiPort=await new Promise((resolve,reject)=>{
    const t=setTimeout(()=>reject(new Error('server startup timeout')),20000)
    let buffer=''
    server.stdout.on('data',b=>{buffer+=b;const m=buffer.match(/LISTENING 127\.0\.0\.1:(\d+)/);if(m){clearTimeout(t);resolve(m[1])}})
    server.once('exit',()=>{clearTimeout(t);reject(new Error('server exited'))})
  })
  frontend=spawn(process.execPath,['node_modules/vite/bin/vite.js','preview','--host','127.0.0.1','--port','1430','--strictPort'],{env:{...process.env,LOCALTUNNEL_API_PORT:apiPort},stdio:'ignore'})
  for(let i=0;i<100;i++){
    if(frontend.exitCode!==null)throw new Error('frontend exited')
    try{if((await fetch('http://127.0.0.1:1430/')).ok)break}catch{}
    if(i===99)throw new Error('frontend timeout')
    await wait(100)
  }
  browser=await chromium.launch({headless:true})
  page=await browser.newPage({viewport:{width:1440,height:900}})
  const pageErrors=[]
  page.on('pageerror',e=>pageErrors.push(e.message))
  stage='login'
  await page.goto('http://127.0.0.1:1430/')
  await page.locator('#username').fill('operator')
  await page.locator('#password').fill('wrong-password-123')
  await page.getByRole('button',{name:'登录',exact:true}).click()
  await page.getByText('登录失败或会话已过期',{exact:true}).waitFor()
  await page.locator('#password').fill(password)
  await page.getByRole('button',{name:'登录',exact:true}).click()
  await page.getByRole('heading',{name:'仪表盘'}).waitFor()
  await page.locator('button:not(.ant-btn-loading)').filter({hasText:'刷新数据'}).waitFor()
  assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0)
  report.real_login_and_memory_session=true
  stage='nodes and devices'
  const menu=name=>page.getByRole('menuitem',{name,exact:true})
  await menu('节点管理').click()
  await page.getByText('Local relay',{exact:true}).waitFor()
  const nodeRow=page.getByTestId('node-overview').getByRole('row').filter({hasText:'Local relay'})
  await nodeRow.getByText('未注册',{exact:true}).waitFor()
  await nodeRow.getByText('test-east',{exact:true}).waitFor()
  await nodeRow.getByText('接收调度',{exact:true}).waitFor()
  await nodeRow.getByText('12 / —',{exact:true}).waitFor()
  await nodeRow.getByText('0 / 0',{exact:true}).waitFor()
  assert.equal(spawnSync(exe,['--set-node-policy',root,localNode,'2','9','test-west','active'],{timeout:20000}).status,0)
  await page.getByRole('button',{name:'刷新数据'}).click()
  await nodeRow.getByText('test-west',{exact:true}).waitFor()
  await nodeRow.getByText('9 / —',{exact:true}).waitFor()
  await page.getByTestId('nodes-count').filter({hasText:/^已加载 100 条$/}).waitFor()
  await page.getByTestId('nodes-more').click()
  await page.getByTestId('nodes-count').filter({hasText:/^已加载 102 条$/}).waitFor()
  await page.getByTestId('nodes-more').waitFor({state:'hidden'})
  report.real_cursor_pagination=true
  report.real_browser_node_overview_and_refresh=true
  await menu('设备管理').click()
  await page.getByRole('button',{name:'生成配对码'}).click()
  const code=await page.getByTestId('pairing').textContent()
  assert.match(code,/^ltpair_[a-f0-9]{64}$/)
  const enrolled=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/devices/enroll',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pairing_code:code,name:'Browser fixture'})})
  assert.equal(enrolled.status,201)
  await enrolled.json()
  await page.getByRole('button',{name:'刷新数据'}).click()
  await page.getByText('Browser fixture',{exact:true}).waitFor()
  await page.getByRole('button',{name:'管理状态'}).click()
  await page.getByText('管理在线：否',{exact:true}).waitFor()
  stage='domains'
  await menu('域名管理').click()
  await page.getByRole('textbox',{name:'域名'}).fill('browser.example.test')
  await page.getByRole('button',{name:'添加域名'}).click()
  await page.getByText('browser.example.test',{exact:true}).waitFor()
  await page.getByText('未验证',{exact:true}).waitFor()
  report.real_node_device_pairing_domain=true
  stage='mapping controls'
  await menu('映射管理').click()
  // Actual Ant Design Vue select controls and the visible popup option.
  // Stable root identifiers are independent of how rc-select forwards ARIA.
  for(const [id,option] of [['mapping-device','Browser fixture'],['mapping-node','Local relay'],['mapping-domain','browser.example.test']]){
    await page.getByTestId(id).click()
    await page.locator('.ant-select-dropdown:visible').getByText(option,{exact:true}).click()
  }
  await page.getByRole('button',{name:'创建草稿'}).click()
  await page.getByRole('button',{name:'运行详情'}).click()
  await page.getByTestId('runtime-state').filter({hasText:/^尚无请求$/}).waitFor()
  await page.getByRole('button',{name:'请求启动'}).click()
  await page.getByText('状态冲突，请刷新并检查版本、域名验证或执行器状态',{exact:true}).waitFor()
  report.real_mapping_and_unverified_activation_denied=true
  stage='edit and delete'
  await page.getByRole('button',{name:'编辑映射',exact:true}).click()
  await page.locator('#edit-local-port').fill('8181')
  await page.getByRole('button',{name:'保存端口',exact:true}).click()
  await page.getByText('映射已更新',{exact:true}).waitFor()
  await page.getByRole('cell',{name:'8181',exact:true}).waitFor()
  await page.getByRole('cell',{name:'2',exact:true}).waitFor()
  await menu('域名管理').click()
  await page.getByRole('button',{name:'删除域名',exact:true}).click()
  await page.locator('.ant-popover:visible').getByRole('button',{name:'确认删除',exact:true}).click()
  await page.getByText('状态冲突，请刷新并检查版本、域名验证或执行器状态',{exact:true}).waitFor()
  await menu('映射管理').click()
  await page.getByRole('button',{name:'删除映射',exact:true}).click()
  await page.locator('.ant-popover:visible').getByRole('button',{name:'确认删除',exact:true}).click()
  await page.getByText('映射已删除',{exact:true}).waitFor()
  await page.getByRole('button',{name:'运行详情'}).waitFor({state:'hidden'})
  await menu('域名管理').click()
  await page.getByRole('button',{name:'删除域名',exact:true}).click()
  await page.locator('.ant-popover:visible').getByRole('button',{name:'确认删除',exact:true}).click()
  await page.getByText('域名已删除',{exact:true}).waitFor()
  await page.getByRole('cell',{name:'browser.example.test',exact:true}).waitFor({state:'hidden'})
  report.real_edit_delete_and_domain_reference_guard=true
  stage='UDP desired draft form'
  await menu('映射管理').click()
  for(const [id,option] of [['mapping-device','Browser fixture'],['mapping-node','Local relay'],['mapping-protocol','UDP']]){
    await page.getByTestId(id).click()
    await page.locator('.ant-select-dropdown:visible').getByText(option,{exact:true}).click()
  }
  await page.getByTestId('mapping-domain').waitFor({state:'hidden'})
  const udpCreated=page.waitForResponse(r=>r.url().endsWith('/api/v1/mappings')&&r.request().method()==='POST'&&r.status()===201)
  await page.getByRole('button',{name:'创建草稿'}).click()
  const udp=await (await udpCreated).json()
  assert.equal(udp.protocol,'udp')
  assert.equal(udp.domain_id,null)
  assert.equal(udp.enabled,false)
  await page.getByRole('button',{name:'运行详情'}).click()
  await page.getByText('UDP 仅限可信操作员预配置的本机回显预览；请求启动不代表实际运行或公网可达。',{exact:true}).waitFor()
  // The card and its static UDP hint render before the real runtime and
  // traffic requests finish. Wait for the actual settled state and enabled
  // control, not just the card's presence. Keep the original assertion.
  await page.getByTestId('runtime-state').filter({hasText:/^尚无请求$/}).waitFor({timeout:10000})
  const udpStartButton=page.getByRole('button',{name:'请求启动',exact:true})
  await udpStartButton.and(page.locator('button:enabled')).waitFor({timeout:10000})
  assert.equal(await udpStartButton.isDisabled(),false)
  const udpPath='/api/v1/mappings/'+udp.id
  const udpStarted=page.waitForResponse(r=>r.url().endsWith(udpPath+'/udp-start')&&r.status()===202)
  await page.getByRole('button',{name:'请求启动'}).click()
  const udpRequest=await (await udpStarted).json()
  assert.equal(udpRequest.state,'queued')
  await page.getByTestId('runtime-state').filter({hasText:/^等待执行器$/}).waitFor()
  // Enabled stop control proves the mutation's busy state has cleared;
  // the start button must still be disabled by the queued request itself.
  await page.getByRole('button',{name:'请求停止',exact:true}).and(page.locator('button:enabled')).waitFor({timeout:10000})
  assert.equal(await udpStartButton.isDisabled(),true)
  const udpStopped=page.waitForResponse(r=>r.url().endsWith(udpPath+'/stop')&&r.status()===202)
  await page.getByRole('button',{name:'请求停止'}).click()
  assert.equal((await (await udpStopped).json()).state,'stopped')
  await page.getByTestId('runtime-state').filter({hasText:/^已停止$/}).waitFor()
  await udpStartButton.and(page.locator('button:enabled')).waitFor({timeout:10000})
  assert.equal(await udpStartButton.isDisabled(),false)
  report.real_browser_udp_request_and_cancel=true
  await page.getByRole('button',{name:'删除映射',exact:true}).click()
  await page.locator('.ant-popover:visible').getByRole('button',{name:'确认删除',exact:true}).click()
  await page.getByText('映射已删除',{exact:true}).waitFor()
  await page.getByRole('button',{name:'运行详情'}).waitFor({state:'hidden'})
  stage='TCP desired draft form'
  await page.getByTestId('mapping-protocol').click()
  await page.locator('.ant-select-dropdown:visible').getByText('TCP',{exact:true}).click()
  await page.getByTestId('mapping-domain').waitFor({state:'hidden'})
  const tcpCreated=page.waitForResponse(r=>r.url().endsWith('/api/v1/mappings')&&r.request().method()==='POST'&&r.status()===201)
  await page.getByRole('button',{name:'创建草稿'}).click()
  const tcp=await (await tcpCreated).json()
  assert.equal(tcp.protocol,'tcp')
  assert.equal(tcp.domain_id,null)
  await page.getByRole('button',{name:'运行详情'}).click()
  await page.getByText('TCP 仅限可信操作员预配置的本机回显预览；请求启动不代表实际运行或公网可达。',{exact:true}).waitFor()
  await page.getByTestId('runtime-state').filter({hasText:/^尚无请求$/}).waitFor()
  const tcpStart=page.getByRole('button',{name:'请求启动',exact:true})
  await tcpStart.and(page.locator('button:enabled')).waitFor({timeout:10000})
  const tcpStarted=page.waitForResponse(r=>r.url().endsWith('/api/v1/mappings/'+tcp.id+'/tcp-start')&&r.status()===202)
  await tcpStart.click()
  assert.equal((await (await tcpStarted).json()).state,'queued')
  await page.getByTestId('runtime-state').filter({hasText:/^等待执行器$/}).waitFor()
  await page.getByRole('button',{name:'请求停止',exact:true}).and(page.locator('button:enabled')).waitFor({timeout:10000})
  assert.equal(await tcpStart.isDisabled(),true)
  const tcpStopped=page.waitForResponse(r=>r.url().endsWith('/api/v1/mappings/'+tcp.id+'/stop')&&r.status()===202)
  await page.getByRole('button',{name:'请求停止'}).click()
  assert.equal((await (await tcpStopped).json()).state,'stopped')
  await page.getByTestId('runtime-state').filter({hasText:/^已停止$/}).waitFor()
  await tcpStart.and(page.locator('button:enabled')).waitFor({timeout:10000})
  report.real_browser_tcp_request_and_cancel=true
  await page.getByRole('button',{name:'删除映射',exact:true}).click()
  await page.locator('.ant-popover:visible').getByRole('button',{name:'确认删除',exact:true}).click()
  await page.getByText('映射已删除',{exact:true}).waitFor()
  await page.getByRole('button',{name:'运行详情'}).waitFor({state:'hidden'})
  await menu('域名管理').click()
  await menu('映射管理').click()
  await page.getByTestId('mapping-protocol').click()
  await page.locator('.ant-select-dropdown:visible').getByText('HTTP',{exact:true}).click()
  await menu('域名管理').click()
  stage='real browser worker lifecycle'
  // Create a new domain through the actual UI, extract only its public TXT
  // challenge from the actual HTTP response, and answer via real TCP DNS.
  const domainCreated=page.waitForResponse(r=>r.url().endsWith('/api/v1/domains')&&r.request().method()==='POST'&&r.status()===201)
  await page.getByRole('textbox',{name:'域名'}).fill('runtime.example.test')
  await page.getByRole('button',{name:'添加域名'}).click()
  const domain=await (await domainCreated).json()
  await writeFile(join(root,'dns_record.json'),JSON.stringify({name:domain.txt_name,value:domain.txt_value}),{mode:0o600})
  await page.getByRole('cell',{name:'runtime.example.test',exact:true}).waitFor()
  await page.getByRole('button',{name:/验\s*证/}).click()
  await page.getByText('DNS TXT 验证成功',{exact:true}).waitFor()
  await menu('映射管理').click()
  for(const [id,option] of [['mapping-device','Browser fixture'],['mapping-node','Local relay'],['mapping-domain','runtime.example.test']]){
    await page.getByTestId(id).click()
    await page.locator('.ant-select-dropdown:visible').getByText(option,{exact:true}).click()
  }
  // Fill the existing real form and capture the actual created mapping ID.
  await page.locator('.mapping-form input[role="spinbutton"]').first().fill(String(fixtureInfo.local))
  const mappingCreated=page.waitForResponse(r=>r.url().endsWith('/api/v1/mappings')&&r.request().method()==='POST'&&r.status()===201)
  await page.getByRole('button',{name:'创建草稿'}).click()
  const mapping=await (await mappingCreated).json()
  assert.equal(mapping.local_port,fixtureInfo.local)
  const {mkdir}=await import('node:fs/promises')
  await mkdir(join(root,'browser_gateway'),{mode:0o700})
  const env={...process.env,LOCALTUNNEL_CORE_CLI:fixtureInfo.core,LOCALTUNNEL_ENGINE:fixtureInfo.engine,LOCALTUNNEL_SERVER_PRIVATE_KEY:fixtureInfo.private,LOCALTUNNEL_SERVER_PUBLIC_KEY:fixtureInfo.public}
  const prefix=join(root,'browser_gateway')
  assert.equal(spawnSync(exe,['--preview-gateway',root,'clear','0','browser_gateway',String(fixtureInfo.gateway),'init'],{env,timeout:20000,stdio:'ignore'}).status,0)
  nginx=spawn('/usr/sbin/nginx',['-p',prefix+'/','-c',join(prefix,'nginx.conf'),'-g','daemon off;'],{stdio:'ignore'})
  const gatewayUrl='http://127.0.0.1:'+fixtureInfo.gateway+'/'
  const probe=url=>new Promise(resolve=>{
    const req=http.get(url,{headers:{Host:'runtime.example.test',Connection:'close'},timeout:2000},r=>{
      let body='';r.setEncoding('utf8');r.on('data',b=>body+=b);r.on('end',()=>resolve([r.statusCode,body]));r.on('error',()=>resolve(null))
    })
    req.on('timeout',()=>req.destroy());req.on('error',()=>resolve(null))
  })
  async function until(fn,description,ms=45000){
    const end=Date.now()+ms
    while(Date.now()<end){if(await fn())return;await wait(250)}
    throw new Error(description)
  }
  await until(async()=>(await probe(gatewayUrl))?.[0]===421,'empty browser gateway unavailable')
  await page.getByRole('button',{name:'运行详情'}).click()
  await page.getByTestId('runtime-state').filter({hasText:/^尚无请求$/}).waitFor()
  runtimePath='/api/v1/mappings/'+mapping.id
  const started=page.waitForResponse(r=>r.url().endsWith(runtimePath+'/start')&&r.status()===202)
  await page.getByRole('button',{name:'请求启动'}).click()
  const startResponse=await started
  adminBearer=await startResponse.request().headerValue('authorization')
  requestId=(await startResponse.json()).request_id
  await page.getByTestId('runtime-state').filter({hasText:/^等待执行器$/}).waitFor()
  assert.equal((await probe(gatewayUrl))[0],421)
  worker=spawn(exe,['--runtime-worker',root,mapping.id,String(mapping.revision),String(fixtureInfo.relay),'browser_bundle','browser_gateway',String(fixtureInfo.gateway),'expected_body'],{env,stdio:'ignore'})
  await until(async()=>{
    assert.equal(worker.exitCode,null,'browser runtime worker exited')
    const r=await probe(gatewayUrl)
    return r?.[0]===200&&r[1]===fixtureInfo.body
  },'real browser requested HTTP traffic never converged')
  await until(async()=>{
    await page.getByRole('button',{name:'刷新状态'}).click()
    await page.locator('button:not(.ant-btn-loading)').filter({hasText:'刷新数据'}).waitFor()
    // Clicking refresh is real API traffic; wait for actual reported phase.
    try{await page.getByTestId('runtime-state').filter({hasText:'已应用（执行器报告）'}).waitFor({timeout:1000});return true}catch{return false}
  },'worker state never displayed')
  for(let i=0;i<3;i++)assert.deepEqual(await probe(gatewayUrl),[200,fixtureInfo.body])
  await until(async()=>{
    const response=page.waitForResponse(r=>r.url().endsWith(runtimePath+'/traffic')&&r.status()===200)
    await page.getByRole('button',{name:'刷新状态'}).click()
    const usage=await (await response).json()
    const observation=usage.observations.find(x=>x.request_id===requestId)
    return observation&&observation.requests>=3&&observation.request_bytes>0&&observation.response_bytes>=3*fixtureInfo.body.length
  },'real gateway traffic counters never reached browser')
  await page.getByTestId('traffic-table').waitFor()
  report.real_gateway_traffic_visible_in_browser=true
  await page.getByRole('button',{name:'请求停止'}).click()
  await until(async()=>worker.exitCode!==null,'browser requested stop did not complete')
  assert.equal(worker.exitCode,0)
  await page.getByRole('button',{name:'刷新状态'}).click()
  await page.getByTestId('runtime-state').filter({hasText:/^已停止$/}).waitFor()
  assert.equal((await probe(gatewayUrl))[0],421)
  assert.equal(await probe('http://127.0.0.1:'+mapping.bind_port+'/'),null)
  report.real_browser_start_stop_noise_gateway=true
  stage='committed audit'
  await menu('操作审计').click()
  await page.getByTestId('audit-table').getByText('执行状态变更',{exact:true}).first().waitFor()
  await page.getByTestId('audit-table').getByRole('cell',{name:'stopped',exact:true}).first().waitFor()
  const audit=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/audit',{headers:{Authorization:adminBearer}})
  assert.equal(audit.status,200)
  const history=await audit.json()
  const transitions=history.events.filter(x=>x.request_id===requestId).map(x=>x.state)
  assert.deepEqual(transitions,['stopped','stopping','running','starting','queued'])
  assert.ok(history.events.some(x=>x.event==='mapping.deleted'))
  assert.ok(history.events.some(x=>x.event==='domain.deleted'))
  report.real_committed_audit_visible_in_browser=true
  stage='commercial owner inventory'
  const cli=(action,input)=>{
    const result=spawnSync(exe,[action,root],{input:JSON.stringify(input),encoding:'utf8',timeout:20000})
    assert.equal(result.status,0,'commercial CLI failed')
    return result.stdout.trim()
  }
  const plan=cli('--commercial-create-plan',{code:'browser-quota',version:1,name:'Browser quota fixture',max_active_devices:3,max_retained_devices:5,max_mappings:7,max_bandwidth_bps:1048576,max_monthly_bytes:123456,max_concurrent_connections:4})
  const other=cli('--commercial-create-account',{username:'other-owner',password,plan_id:plan,expires_at:null})
  const entitlement=async()=>{
    const r=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/commercial/entitlement',{headers:{Authorization:adminBearer}})
    assert.equal(r.status,200)
    return (await r.json()).entitlement
  }
  const own=await entitlement()
  assert.notEqual(own.tenant_id,other)
  const assign=(state,expires_at,revision)=>cli('--commercial-assign',{tenant_id:own.tenant_id,plan_id:plan,expected_revision:revision,state,expires_at})
  assign('active',null,own.revision)
  await menu('套餐与额度').click()
  const card=page.getByTestId('commercial-entitlement')
  const usage=page.getByTestId('commercial-usage')
  await card.getByText('Browser quota fixture',{exact:true}).waitFor()
  await card.getByText(own.tenant_id,{exact:true}).waitFor()
  assert.equal(await card.getByText(other,{exact:true}).count(),0)
  const active=await entitlement()
  assert.equal(active.plan_id,plan)
  assert.equal(active.active_devices,1)
  assert.equal(active.mappings,1)
  await usage.getByText('1 / 3',{exact:true}).waitFor()
  await usage.getByText('1 / 5',{exact:true}).waitFor()
  await usage.getByText('1 / 7',{exact:true}).waitFor()
  await usage.getByText('0 / 4',{exact:true}).waitFor()
  await usage.getByText('1,048,576',{exact:true}).waitFor()
  await usage.getByText(active.month_utc+'：0 / 123,456',{exact:true}).waitFor()
  assign('suspended',null,active.revision)
  await page.getByRole('button',{name:'刷新数据'}).click()
  await card.getByText('已暂停',{exact:true}).waitFor()
  const suspended=await entitlement()
  assign('active',Math.floor(Date.now()/1000)-60,suspended.revision)
  await page.getByRole('button',{name:'刷新数据'}).click()
  await card.getByText('已过期',{exact:true}).waitFor()
  report.real_browser_commercial_entitlement_and_refresh=true
  // Independent browser context and real second owner login.
  const otherPage=await browser.newPage()
  try{
    await otherPage.goto('http://127.0.0.1:1430/')
    await otherPage.locator('#username').fill('other-owner')
    await otherPage.locator('#password').fill(password)
    await otherPage.getByRole('button',{name:'登录',exact:true}).click()
    await otherPage.getByRole('menuitem',{name:'套餐与额度',exact:true}).click()
    const otherCard=otherPage.getByTestId('commercial-entitlement')
    await otherCard.getByText(other,{exact:true}).waitFor()
    await otherCard.getByText('有效',{exact:true}).waitFor()
    assert.equal(await otherCard.getByText(own.tenant_id,{exact:true}).count(),0)
    await otherPage.getByTestId('commercial-usage').getByText('0 / 3',{exact:true}).waitFor()
    await otherPage.getByTestId('commercial-usage').getByText('0 / 7',{exact:true}).waitFor()
    await otherPage.getByRole('button',{name:'退出登录'}).click()
    await otherCard.waitFor({state:'hidden'})
    assert.equal(await otherPage.evaluate(()=>localStorage.length+sessionStorage.length),0)
  }finally{await otherPage.close()}
  report.real_browser_commercial_owner_isolation=true
  stage='allocation overview'
  const nodeCredential=spawnSync(exe,['--relay-issue',root,localNode],{timeout:20000,encoding:'utf8'})
  assert.equal(nodeCredential.status,0)
  const heartbeat=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/relay/heartbeat',{method:'POST',
    headers:{Authorization:'Bearer '+nodeCredential.stdout.trim(),'Content-Type':'application/json'},
    body:JSON.stringify({protocol_version:1,generation:1,capacity:9})})
  assert.equal(heartbeat.status,204)
  const devs=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/devices',{headers:{Authorization:adminBearer}})
  const dev=(await devs.json()).find(d=>d.name==='Browser fixture')
  assert.ok(dev)
  const allocationSpec={request_key:randomBytes(16).toString('hex'),device_id:dev.id,node_id:localNode,protocol:'tcp',local_port:8080,bind_port:29999}
  const createAllocation=()=>fetch('http://127.0.0.1:'+apiPort+'/api/v1/allocations',{method:'POST',
    headers:{Authorization:adminBearer,'Content-Type':'application/json'},body:JSON.stringify(allocationSpec)})
  // Previous commercial phase intentionally left the owner expired.
  // Exercise the real admission denial, then renew the same plan with
  // its current revision before testing a successful reservation.
  const expired=await entitlement()
  assert.equal(expired.effective_state,'expired')
  assert.equal((await createAllocation()).status,409)
  assign('active',null,expired.revision)
  const renewed=await entitlement()
  assert.equal(renewed.effective_state,'active')
  assert.equal(renewed.revision,expired.revision+1)
  const refreshedHeartbeat=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/relay/heartbeat',{method:'POST',
    headers:{Authorization:'Bearer '+nodeCredential.stdout.trim(),'Content-Type':'application/json'},
    body:JSON.stringify({protocol_version:1,generation:1,capacity:9})})
  assert.equal(refreshedHeartbeat.status,204)
  const allocationResponse=await createAllocation()
  assert.equal(allocationResponse.status,201)
  const allocation=await allocationResponse.json()
  await menu('分配与切换').click()
  const allocationRow=page.getByTestId('allocation-overview').getByRole('row').filter({hasText:allocation.id})
  await allocationRow.getByText('未签发许可',{exact:true}).waitFor()
  await page.getByTestId('allocations-count').getByText('已加载 1 条',{exact:true}).waitFor()
  await allocationRow.getByRole('button',{name:'取消分配',exact:true}).click()
  await page.locator('.ant-popover:visible').getByRole('button',{name:'确认取消',exact:true}).click()
  await allocationRow.getByText('已取消',{exact:true}).waitFor()
  await allocationRow.getByText('不可直接取消',{exact:true}).waitFor()
  report.real_browser_allocation_overview_history=true
  stage='browser allocation create and conflict'
  const form=page.getByTestId('allocation-create')
  await form.getByTestId('allocation-device').click()
  await page.locator('.ant-select-dropdown:visible').getByText('Browser fixture',{exact:true}).click()
  await form.getByTestId('allocation-node').click()
  await page.locator('.ant-select-dropdown:visible').getByText('Local relay',{exact:true}).click()
  await page.locator('#allocation-bind-port').fill('29999')
  const beatAgain=async()=>assert.equal((await fetch('http://127.0.0.1:'+apiPort+'/api/v1/relay/heartbeat',{method:'POST',
    headers:{Authorization:'Bearer '+nodeCredential.stdout.trim(),'Content-Type':'application/json'},
    body:JSON.stringify({protocol_version:1,generation:1,capacity:9})})).status,204)
  await beatAgain()
  const createdResponse=page.waitForResponse(r=>r.url().endsWith('/api/v1/allocations')&&r.request().method()==='POST')
  await form.getByRole('button',{name:'创建分配预留',exact:true}).click()
  const createdHttp=await createdResponse
  assert.equal(createdHttp.status(),201)
  const created=await createdHttp.json()
  const submitted=createdHttp.request().postDataJSON()
  assert.match(submitted.request_key,/^[a-f0-9]{32}$/)
  assert.equal(submitted.device_id,dev.id)
  assert.equal(submitted.node_id,localNode)
  assert.equal(submitted.bind_port,29999)
  assert.notEqual(created.id,allocation.id)
  const createdRow=page.getByTestId('allocation-overview').getByRole('row').filter({hasText:created.id})
  await createdRow.getByText('未签发许可',{exact:true}).waitFor()
  await page.getByText('分配已预留（未启动）',{exact:true}).waitFor()
  await beatAgain()
  const rejectedResponse=page.waitForResponse(r=>r.url().endsWith('/api/v1/allocations')&&r.request().method()==='POST')
  await form.getByRole('button',{name:'创建分配预留',exact:true}).click()
  const rejected=await rejectedResponse
  assert.equal(rejected.status(),409)
  assert.notEqual(rejected.request().postDataJSON().request_key,submitted.request_key)
  await page.getByText('状态冲突，请刷新并检查版本、域名验证或执行器状态',{exact:true}).waitFor()
  await page.getByTestId('allocations-count').getByText('已加载 2 条',{exact:true}).waitFor()
  await createdRow.getByRole('button',{name:'取消分配',exact:true}).click()
  await page.locator('.ant-popover:visible').getByRole('button',{name:'确认取消',exact:true}).click()
  await createdRow.getByText('已取消',{exact:true}).waitFor()
  report.real_browser_allocation_create_cancel_conflict=true
  stage='browser auto failover authorization'
  {
    // Real finite TCP permission and claim through the loopback API.
    // This fixture only claims authorization, it does not start a process.
    // The independent TLS integration suite exercises actual guarded Noise.
    const ownerPost=async(path,data,status)=>{
      const r=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/'+path,{method:'POST',
        headers:{Authorization:adminBearer,'Content-Type':'application/json'},body:JSON.stringify(data)})
      assert.equal(r.status,status,'owner operation '+path.split('/').at(-1))
      return r.json()
    }
    await beatAgain()
    const finite=await ownerPost('allocations',{...allocationSpec,request_key:randomBytes(16).toString('hex')},201)
    const revision=renewed.revision
    const finitePrefix='allocations/'+finite.id
    const expected={expected_generation:1,expected_mapping_revision:finite.mapping_revision,expected_entitlement_revision:revision}
    await ownerPost(finitePrefix+'/budget-preview',{...expected,rate_bytes_per_second:65536,monthly_bytes:4096,connection_slots:1},201)
    const {grant}=await ownerPost(finitePrefix+'/budget-grant',expected,201)
    await ownerPost(finitePrefix+'/budget-start-intent',{grant_id:grant.id,expected_generation:2,relay_port:39999},201)
    const claim=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/relay/budget-start-claim',{method:'POST',
      headers:{Authorization:'Bearer '+nodeCredential.stdout.trim(),'Content-Type':'application/json'},
      body:JSON.stringify({protocol_version:1,grant_id:grant.id,allocation_id:finite.id,mapping_id:finite.mapping_id,
        mapping_revision:finite.mapping_revision,node_id:localNode,node_generation:finite.node_generation,generation:2,
        relay_port:39999,nonce:randomBytes(16).toString('hex')})})
    assert.equal(claim.status,200)
    assert.equal((await claim.json()).executable,true)
    await page.getByRole('button',{name:'刷新数据'}).click()
    const finiteRow=page.getByTestId('allocation-overview').getByRole('row').filter({hasText:finite.id})
    await finiteRow.getByRole('button',{name:'授权自动预留',exact:true}).click()
    await page.locator('.ant-popover:visible').getByRole('button',{name:'确认授权',exact:true}).click()
    await finiteRow.getByText('自动预留 已授权',{exact:true}).waitFor()
    await page.getByText('自动切换预留已授权（不启动转发）',{exact:true}).waitFor()
    await finiteRow.getByRole('button',{name:'撤销自动预留',exact:true}).click()
    await page.locator('.ant-popover:visible').getByRole('button',{name:'确认撤销',exact:true}).click()
    await finiteRow.getByText('自动预留 已撤销',{exact:true}).waitFor()
    await finiteRow.getByRole('button',{name:'授权自动预留',exact:true}).waitFor({state:'hidden'})
    await finiteRow.getByRole('button',{name:'撤销自动预留',exact:true}).waitFor({state:'hidden'})
    const list=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/allocations',{headers:{Authorization:adminBearer}})
    assert.equal(list.status,200)
    const finiteStatus=(await list.json()).allocations.find(a=>a.id===finite.id)
    assert.equal(finiteStatus.auto_state,'cancelled')
    assert.equal(finiteStatus.auto_enable_revision,null)
    assert.equal(finiteStatus.auto_revocable,false)
    assert.equal(finiteStatus.successor_id,null)
    assert.equal(finiteStatus.cancellable,false)
    // Cross-owner visibility and write checks, using a separate real login.
    const foreignLogin=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/auth/login',{method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'other-owner',password})})
    assert.equal(foreignLogin.status,200)
    const foreignBearer='Bearer '+(await foreignLogin.json()).access_token
    const foreignList=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/allocations',{headers:{Authorization:foreignBearer}})
    assert.equal(foreignList.status,200)
    assert.equal((await foreignList.json()).allocations.length,0)
    const foreignWrite=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/'+finitePrefix+'/auto-failover',{method:'POST',
      headers:{Authorization:foreignBearer,'Content-Type':'application/json'},
      body:JSON.stringify({grant_id:grant.id,expected_entitlement_revision:revision,enabled:true})})
    assert.equal(foreignWrite.status,409)
    report.real_browser_auto_failover_opt_in_and_irreversible_cancel=true
    stage='browser manual successor reservation and start authorization'
    // This prior fixture claimed permission but never launched any engine.
    // Complete actual expiry fencing, node observation and trusted local
    // retirement via their real interfaces, not synthetic database rows.
    const secondNode=spawnSync(exe,['--add-node',root,'Successor relay'],{encoding:'utf8',timeout:20000})
    assert.equal(secondNode.status,0)
    const successorNode=secondNode.stdout.trim()
    const secondCredential=spawnSync(exe,['--relay-issue',root,successorNode],{encoding:'utf8',timeout:20000})
    assert.equal(secondCredential.status,0)
    const beatSuccessor=async()=>assert.equal((await fetch('http://127.0.0.1:'+apiPort+'/api/v1/relay/heartbeat',{method:'POST',
      headers:{Authorization:'Bearer '+secondCredential.stdout.trim(),'Content-Type':'application/json'},
      body:JSON.stringify({protocol_version:1,generation:1,capacity:9})})).status,204)
    await until(async()=>{
      const r=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/'+finitePrefix+'/fence',{method:'POST',
        headers:{Authorization:adminBearer,'Content-Type':'application/json'},body:JSON.stringify({expected_generation:2,grant_id:grant.id})})
      assert.ok([201,409].includes(r.status))
      return r.status===201
    },'center expiry fence unavailable',25000)
    // In this isolated permission-only fixture no worker was started.
    // Verify both exact local ports are bindable before the test attestation.
    const probePorts=spawnSync('python3',['-c','import socket,sys; sockets=[socket.socket() for _ in sys.argv[1:]]; [s.bind(("127.0.0.1",int(p))) for s,p in zip(sockets,sys.argv[1:])]',String(finite.bind_port),'39999'],{timeout:5000})
    assert.equal(probePorts.status,0)
    const cleanup=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/relay/budget-cleanup-report',{method:'POST',
      headers:{Authorization:'Bearer '+nodeCredential.stdout.trim(),'Content-Type':'application/json'},
      body:JSON.stringify({protocol_version:1,allocation_id:finite.id,grant_id:grant.id,node_id:localNode,node_generation:finite.node_generation,
        fenced_generation:3,relay_port:39999,bind_port:finite.bind_port,nonce:randomBytes(16).toString('hex')})})
    assert.equal(cleanup.status,200)
    assert.equal((await cleanup.json()).resources_released,false)
    for(const [action,confirmation] of [['--recover-relay-budget','offline_engine_and_guard_verified_stopped'],['--retire-relay-budget','offline_ports_and_engine_verified_stopped']]){
      assert.equal(spawnSync(exe,[action,root,finite.id,grant.id,confirmation],{timeout:20000}).status,0)
    }
    await beatSuccessor()
    await page.getByRole('button',{name:'刷新数据'}).click()
    await finiteRow.getByText('已退役',{exact:true}).waitFor()
    // A fresh heartbeat is not operator-approved scheduling capacity.
    // The newly registered successor must initially be rejected.
    const deniedReserve=page.waitForResponse(r=>r.url().endsWith('/'+finite.id+'/failover')&&r.request().method()==='POST')
    await finiteRow.getByRole('button',{name:'申请替代预留',exact:true}).click()
    await page.locator('.ant-popover:visible').getByRole('button',{name:'确认替代预留',exact:true}).click()
    assert.equal((await deniedReserve).status(),409)
    await page.getByText('状态冲突，请刷新并检查版本、域名验证或执行器状态',{exact:true}).waitFor()
    const noLink=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/allocations',{headers:{Authorization:adminBearer}})
    assert.equal(noLink.status,200)
    assert.equal((await noLink.json()).allocations.find(a=>a.id===finite.id).successor_id,null)
    assert.equal(spawnSync(exe,['--set-node-policy',root,successorNode,'1','9','test-west','active'],{timeout:20000}).status,0)
    await beatSuccessor()
    await page.getByRole('button',{name:'刷新数据'}).click()
    await page.locator('button:not(.ant-btn-loading)').filter({hasText:'刷新数据'}).waitFor()
    const reserveResponse=page.waitForResponse(r=>r.url().endsWith('/'+finite.id+'/failover')&&r.request().method()==='POST')
    await finiteRow.getByRole('button',{name:'申请替代预留',exact:true}).click()
    await page.locator('.ant-popover:visible').getByRole('button',{name:'确认替代预留',exact:true}).click()
    const reservedHttp=await reserveResponse
    assert.equal(reservedHttp.status(),201)
    const reserved=await reservedHttp.json()
    assert.equal(reserved.executable,false)
    assert.equal(reserved.monthly_refunded,false)
    assert.equal(reserved.link.node_id,successorNode)
    const successorId=reserved.link.successor_id
    const successorRow=page.getByTestId('allocation-overview').getByRole('row').filter({has:page.getByText(successorId,{exact:true})})
    await successorRow.getByText('未签发许可',{exact:true}).waitFor()
    await finiteRow.getByRole('button',{name:'申请替代预留',exact:true}).waitFor({state:'hidden'})
    const startButton=successorRow.getByRole('button',{name:'签发替代启动许可',exact:true})
    assert.equal(await startButton.isEnabled(),false)
    await successorRow.getByRole('spinbutton',{name:'替代中转端口'}).fill('39998')
    await beatSuccessor()
    const startReply=page.waitForResponse(r=>r.url().endsWith('/'+successorId+'/failover-start')&&r.request().method()==='POST')
    await startButton.click()
    await page.locator('.ant-popover:visible').getByRole('button',{name:'确认签发许可',exact:true}).click()
    const startHttp=await startReply
    assert.equal(startHttp.status(),201)
    const started=await startHttp.json()
    assert.equal(started.scope,'failover_guarded_start_intent')
    assert.equal(started.executable,false)
    assert.equal(started.intent.claimed_at,null)
    assert.equal(started.intent.relay_port,39998)
    assert.equal(started.grant.allocation_id,successorId)
    await successorRow.getByText('等待领取',{exact:true}).waitFor()
    await startButton.waitFor({state:'hidden'})
    await page.getByText('替代启动许可已签发，等待节点领取（未证明转发在线）',{exact:true}).waitFor()
    const latest=await fetch('http://127.0.0.1:'+apiPort+'/api/v1/allocations',{headers:{Authorization:adminBearer}})
    const latestRows=(await latest.json()).allocations
    const source=latestRows.find(a=>a.id===finite.id),successor=latestRows.find(a=>a.id===successorId)
    assert.equal(source.successor_id,successorId)
    assert.equal(source.failover_reserve_revision,null)
    assert.equal(successor.source_id,finite.id)
    assert.equal(successor.source_grant_id,grant.id)
    assert.equal(successor.failover_start_revision,null)
    assert.equal(successor.claimed_at,null)
    report.real_browser_successor_reserve_and_explicit_start_intent=true
  }
  stage='logout'
  await page.getByRole('button',{name:'退出登录'}).click()
  await page.getByRole('heading',{name:'管理后台登录'}).waitFor()
  assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0)
  assert.deepEqual(pageErrors,[])
  report.logout_no_browser_errors=true
}catch(e){
  // Print only the named test phase, not the DOM, request bodies, or secrets.
  console.error('Admin browser E2E failed at phase: '+stage)
  throw e
}finally{
  if(worker&&worker.exitCode===null&&runtimePath&&requestId&&adminBearer){
    try{
      await fetch('http://127.0.0.1:'+apiPort+runtimePath+'/stop',{method:'POST',headers:{Authorization:adminBearer,'Content-Type':'application/json'},body:JSON.stringify({request_id:requestId}),signal:AbortSignal.timeout(4000)})
      for(let i=0;i<400&&worker.exitCode===null;i++)await wait(100)
    }catch{}
  }
  await close(worker);await close(nginx)
  if(browser)await browser.close()
  await close(frontend);await close(server)
  if(fixture)fixture.stdin.end()
  await close(fixture)
  await rm(root,{recursive:true,force:true})
  await writeFile(evidence,JSON.stringify(report,null,2))
}
