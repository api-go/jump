const byId = id => document.getElementById(id)
const vocabulary = {
  '当前连接':'Active sessions','节点':'Nodes','人员':'People','访问组':'Access groups','审计':'Audit','近期审计':'Audit history',
  '名称':'Name','姓名':'Name','公钥数量':'Keys','状态':'Status','节点别名':'Alias','系统账号':'Account',
  '在线':'Online','离线':'Offline','时间':'Time','事件':'Event','操作者':'Actor','详情':'Details',
  '最后连接时间':'Last connected','最后使用时间':'Last used','最后使用者':'Last user','最后使用节点':'Last node','客户端 IP':'Client IP',
  '操作':'Actions','用户':'User','查看':'View','编辑':'Edit','删除':'Delete','撤销':'Revoke','刷新':'Refresh',
  '开始时间':'From','结束时间':'Through','筛选':'Apply','重置':'Reset','上一页':'Previous','下一页':'Next',
  '复制':'Copy','标识':'ID','权限':'Permissions','组名':'Group name',
  '关闭':'Close','保存':'Save','SSH 公钥，每行一把':'SSH public keys, one per line','节点注册公钥':'Registration key',
  'SSH 主机公钥':'SSH host key','内容':'Content','复制接入指引':'Copy instructions',

}
function translate(value) { return en && Object.hasOwn(vocabulary,value) ? vocabulary[value] : value }
if (en) {

  for (const element of document.querySelectorAll('button,span,h2,label,p')) {
    for (const node of element.childNodes) {
      if (node.nodeType === 3) node.textContent = translate(node.textContent.trim())
    }
  }
  const guide = byId('guide')
  guide.querySelector('pageheader')?.setAttribute('heading','AI integration')
  const paragraphs = guide.querySelectorAll('p')
  paragraphs[0].textContent = 'Issue a key for each client. Store it in JUMP_API_KEY. Open an existing key to copy its token. Use Bearer authentication.'
  paragraphs[1].textContent = 'read lists policy and status, audit reads events, invite issues enrollment links, write replaces the entire access policy.'
  paragraphs[2].textContent = 'Save the ETag from GET api/policy. PUT the complete policy object with If-Match and application/json. Reload and merge on 412. The admin scope grants account and API key management.'
}
let apiKeys = {}
let me
const pages = {
  accounts:['账号','名称','标识','访问组'],
  nodes: ['节点', '节点别名', '状态', '系统账号', '访问组', '最后连接时间', '客户端 IP', '最后使用者', '最后使用时间'],
  operators: ['人员', '姓名', '公钥数量', '访问组', '最后连接时间', '客户端 IP', '最后使用节点', '最后使用时间'],
  groups: ['访问组', '组名', '人员', '节点'],
  audit: ['近期审计', '时间', '事件', '操作者', '节点', '客户端 IP', '详情'],
  keys: ['API Key', '名称', '标识', '权限']
}
let current, revision, policy, lastActivity, liveTimer, liveRequest, tunnelVersion
let generation = 0
const filters = byId('filters')
const dateText = value => value ? new Date(value).toLocaleString('sv-SE',{dateStyle:'short',timeStyle:'medium'}) : '—'

async function request(path, options) {
  const response = await fetch('api/' + path, options)
  if (!response.ok) throw Error(await response.text())
  return response
}

function createLabel() {
  if (Hash.jumpPage === 'accounts') return tr('创建子账号','Create account')
  return Hash.jumpPage === 'keys' ? tr('创建API key','Create API key') : tr('新增人员','Add person')
}

let temporary = {}
async function copyCommand() {
  const command = workspace.command
  if (!command || workspace.busy) return
  try {
    await navigator.clipboard.writeText(command)
    Toast.show(tr('注册命令已复制','Command copied'), {type:'success',buttons:[]})
  } catch { details(tr('安装命令','Installation command'),command) }
}

function editGroup(name) { edit(name,'groups') }
function selectGroup(name) {
  Hash.jumpGroup = name || ''
}

async function removeGroup() {
  if (!workspace.group || !confirm(tr('删除访问组及其授权？','Delete group and grants?'))) return
  const next = structuredClone(policy)
  delete next.groups[workspace.group]
  try {
    await save(next)
    selectGroup(null)
  } catch (error) { byId('status').textContent = error.message }
}

function activateRecord(item) {
  if (!workspace.admin || !['nodes','operators'].includes(current)) return openRecord(item)
  const field = current==='nodes' ? 'node' : 'user'
  const label = temporary[item.id] ? item.id : policy[current][item.id].name
  Hash.jumpAudit = {field,id:item.id,label}
  Hash.jumpPage = 'audit'
}

function restoreAudit() {
  const target = Hash.jumpAudit
  filters.reset()
  if (['node','user'].includes(target?.field)) filters.elements[target.field].value = target.label
}

function openRecord(item) {
  if (current === 'audit') showAudit(item.event)
  else edit(item.id)
}

async function removeSelected(ids) {
  const section = current
  if (!ids.length || workspace.busy || section === 'audit') return
  const message = section === 'keys' ? tr('确认撤销密钥','Revoke keys') : tr('确认删除并移除分组授权','Delete and remove group grants')
  if (!confirm(message + ' — ' + ids.map(id=>policy?.[section]?.[id]?.name || temporary[id]?.name || id).join('、'))) return
  workspace.busy = true
  let failure
  try {
    if (section === 'accounts') {
      for (const id of ids) if (id !== me.id) await mutate('accounts/'+id,'DELETE',undefined,'accounts')
    } else if (section === 'keys') {
      for (const id of ids) await request('keys/' + encodeURIComponent(id), {method:'DELETE',headers:{'X-Jump-Request':'keys'}})
    } else {
      const next = structuredClone(policy)
      for (const id of ids) {
        if (section === 'nodes' && temporary[id]) await request('temporary/'+id,{method:'DELETE',headers:{'X-Jump-Request':'revoke'}})
        else delete next[section][id]
      }
      if (section === 'nodes' && ids.every(id=>temporary[id])) return await refresh()
      for (const group of Object.values(next.groups)) {
        group[section] = (group[section] || []).filter(id => !ids.includes(id))
      }
      await save(next)
    }
  } catch (error) { failure = error }
  await refresh()
  if (failure) byId('status').textContent = failure.message
}

function row(id,values) {
  const item = {id}
  values.forEach((value,index) => { item['field'+index] = value || '—' })
  return item
}

function localDay() {
  const now = new Date()
  return [now.getFullYear(),String(now.getMonth()+1).padStart(2,'0'),String(now.getDate()).padStart(2,'0')].join('-')
}

function auditQuery() {
  const query = Object.fromEntries(new FormData(filters))
  if (query.category!=='session') delete query.merge
  const target = Hash.jumpAudit
  if (['node','user'].includes(target?.field) && query[target.field]===target.label) {
    query[target.field+'ID'] = target.id
    delete query[target.field]
  }
  const start = new Date((query.day || localDay())+'T00:00:00')
  delete query.day
  query.from = start.getTime()
  query.until = start.setDate(start.getDate()+1)
  return query
}

filters.onsubmit = event => event.preventDefault()
let pendingFilter
filters.oninput = event => {
  if (event.isComposing) return
  clearTimeout(pendingFilter)
  const update = () => {
    if (current === 'audit') refresh()
  }
  if (['user','node','search'].includes(event.target.name)) {
    pendingFilter = setTimeout(update,180)
  } else update()
}

const eventNames = {
  'terminal program started':'交互程序启动',
  'terminal replay saved':'终端回放已保存','terminal replay failed':'终端回放保存失败',
  'editor diff saved':'文件差异已保存','editor diff unavailable':'文件差异不可用','audit media accessed':'查看回放或差异',
  'account changed':'后台账号变更','temporary renamed':'临时节点改名',
  'temporary enrolled':'临时节点登记','temporary expired':'临时节点过期','temporary revoked':'撤销临时节点',
  'node invitation issued':'签发节点邀请', 'node enrolled':'节点首次登记', 'node online':'反向连接上线',
  'node offline':'反向连接断开', 'node registration reset':'节点配置变更，重置连接',
  'access rejected':'SSH 入口拒绝', 'session rejected':'新会话授权拒绝', 'target connection failed':'目标 SSH 连接失败',
  'session opened':'目标会话建立', 'session exit':'目标进程退出', 'session closed':'会话通道关闭',
  'command requested':'远程命令请求', 'terminal line submitted':'交互终端提交命令',
  'terminal input could not be reconstructed':'终端输入未确认', 'file open failed':'文件打开失败',
  'file transfer':'文件传输', 'file audit interrupted':'文件审计中断', 'policy changed':'访问策略变更',
  'policy write failed':'策略保存失败', 'API key revealed':'读取 API 密钥','API key changed':'API 密钥变更', 'API request':'API 调用',
  'admin listener stopped':'后台监听停止', 'jump stopped':'跳板停止', 'key migration failed':'密钥迁移失败'
}
const eventLabel = name => en ? name : eventNames[name] ?? name

function clientIP(source) {
  return source?.replace(/:\d+$/,'').replace(/^\[|\]$/g,'') || ''
}

const auditLabels = {
  replayID:'回放 ID',diffID:'差异 ID',mediaID:'资料 ID',truncated:'已截断',replay:'终端回放',kind:'类型',
  time:'时间',level:'级别',msg:'事件',node:'节点',nodeID:'节点 ID',operator:'操作人',operatorID:'操作人 ID',
  source:'来源地址',key:'公钥指纹',connection:'连接 ID',command:'命令或输入',input:'记录方式',reason:'原因',
  path:'路径',uploadBytes:'上传字节',downloadBytes:'下载字节',outcome:'结果',status:'状态码',flags:'标志',
  openFlags:'打开标志',administrator:'管理员',account:'账号',accountID:'账号 ID',passwordChanged:'密码已更新',
  name:'名称',group:'分组 ID',groups:'分组',nodes:'节点',operators:'人员',registrationKey:'注册公钥指纹',
  before:'变更前',after:'变更后',keyID:'密钥 ID',scope:'权限',scopes:'权限',method:'请求方法',error:'错误',
  allowTemporary:'允许临时注册',forwardPort:'转发端口',publicKeys:'SSH 公钥',hostKey:'主机公钥'
}
const auditReasons = {
  parser:tr('虚拟终端无法读取当前行','Terminal row unavailable'),
  resize:tr('虚拟终端尺寸更新失败','Terminal resize failed'),
  redraw:tr('终端重绘后无法确认提示符','Prompt changed after redraw'),
  no_echo:tr('未匹配到可验证的终端回显，可能是隐藏输入','No verified echo, possibly hidden input'),
  limit:tr('输入超过审计缓冲区限制','Audit buffer limit exceeded'),
  history:tr('无法确认历史命令的最终内容','Unverified history entry'),
  completion:tr('无法确认自动补全后的内容','Unverified completion'),
  unsupported:tr('未识别的终端编辑操作','Unsupported terminal edit'),
  encoding:tr('输入不是有效的 UTF-8 文本','Invalid UTF-8 input')
}

function auditFields(entry, policySnapshot) {
  const list = document.createElement('dl')
  list.className = 'row gy-1'
  for (let [key,value] of Object.entries(entry)) {
    if (value == null || value === '') continue
    if (['before','after'].includes(key) && typeof value === 'string') {
      try { value = JSON.parse(value) } catch { value=tr('旧版快照无法解析','Snapshot unavailable') }
      policySnapshot = value
    }
    const term = document.createElement('dt')
    term.className = 'col-sm-3 text-break'
    term.textContent = en ? key : auditLabels[key] || key
    const field = document.createElement('dd')
    field.className = 'col-sm-9 text-break'
    if (key==='msg') value=eventLabel(value)
    if (key==='time') value=dateText(value)
    if (key==='reason') value=auditReasons[value] || value
    if (key==='input') value=({vt:tr('虚拟终端回显','Virtual terminal'),exec:tr('SSH 执行请求','SSH exec'),echo:tr('终端回显','Terminal echo'),
      history:tr('历史命令与回显匹配','History and echo'),completion:tr('补全与回显匹配','Completion and echo')})[value] || value
    if (!en && key==='outcome') value=({success:'成功',failed:'失败',interrupted:'中断'})[value] || value
    if (typeof value==='boolean') value=value?tr('是','Yes'):tr('否','No')
    if (Array.isArray(value)) value=value.map(id=>policySnapshot?.[key]?.[id]?.name || id).join('、') || '—'
    if (typeof value==='object') {
      const fold=document.createElement('details')
      const title=document.createElement('summary')
      title.textContent=value.name || tr('查看明细','Details')
      fold.append(title,auditFields(value,policySnapshot))
      field.append(fold)
    } else if (key==='command') {
      const text = document.createElement('pre')
      text.className='text-wrap text-break'
      text.textContent=value
      field.append(text)
    } else field.textContent=value
    list.append(term,field)
  }
  return list
}

function commandCount(confirmed,unresolved) {
  return [tr(confirmed+' 条命令',confirmed+' commands'),unresolved && tr(unresolved+' 次输入未确认',unresolved+' unverified inputs')].filter(Boolean).join(' · ')
}

async function loadAudit({page,pagesize},signal) {
  const query = new URLSearchParams({...auditQuery(),page,pagesize})
  const result = await (await request('audit?' + query,{signal})).json()
  if (signal.aborted) return {rows:[],total:0}
  for (const key of ['users','nodes']) {
    byId('audit-'+key).replaceChildren(...(result[key] || []).map(value=>new Option(value,value)))
  }
  const rows = result.lines.map((line,index) => {
    const event = JSON.parse(line)
    const summary = result.sessions?.[event.connection]
    if (summary?.connections?.length>1) event.connections = summary.connections
    const count = event.connections?.length
    const description = query.get('category')==='session'
      ? [count && tr(count+' 次连接',count+' connections'),commandCount(summary?.commands || 0,summary?.unresolved || 0)].filter(Boolean).join(' · ')
      : event.path || event.name || event.account || event.outcome || event.scope || event.method
    const label = summary && !['session rejected','target connection failed'].includes(event.msg)
      ? tr('SSH 会话','SSH session') : eventLabel(event.msg)
    const item = row(index,[dateText(event.time),event.temporary && query.get('category')==='session' ? '⏳ '+tr('临时会话','Temporary session') : label,event.operator || event.administrator || event.keyID,event.node,clientIP(event.source),description])
    return {...item,event}
  })
  return {rows,total:result.total}
}

let player, playerLoader, mediaTrigger
function clearEditor() {
  byId('fields').replaceChildren()
}
function loadPlayer() {
  if (playerLoader) return playerLoader
  playerLoader = new Promise((resolve,reject)=>{
    const style = document.createElement('link')
    style.rel = 'stylesheet'
    style.href = 'player/asciinema-player.css'
    const script = document.createElement('script')
    script.src = 'player/asciinema-player.min.js'
    script.onload = resolve
    script.onerror = () => {
      playerLoader = null
      reject(Error(tr('播放器加载失败','Could not load player')))
    }
    document.head.append(style,script)
  })
  return playerLoader
}

function closeMedia() {
  player?.dispose()
  player = null
  byId('mediaBody').replaceChildren()
  byId('mediaPanel').hidden = true
  mediaTrigger?.setAttribute('aria-expanded','false')
  mediaTrigger = null
}

function clearSession() {
  closeMedia()
  byId('sessionList').replaceChildren()
}

async function renderMedia(item) {
  const container = document.createElement('div')
  container.className = 'h-100'
  container.textContent = tr('加载中…','Loading…')
  byId('mediaBody').replaceChildren(container)
  try {
    if (item.diffID) {
      const text = await (await request('media/diff/'+item.diffID)).text()
      if (!container.isConnected) return
      const diff = document.createElement('pre')
      for (const line of text.split('\n')) {
        const part = document.createElement('span')
        part.className = line.startsWith('+') ? 'text-success' : line.startsWith('-') ? 'text-danger' : ''
        part.textContent = line+'\n'
        diff.append(part)
      }
      container.replaceChildren(diff)
    } else {
      const [data] = await Promise.all([request('media/cast/'+item.replayID).then(res=>res.text()),loadPlayer()])
      if (!container.isConnected) return
      container.replaceChildren()
      const timing = item.offset ? {startAt:item.offset} : {idleTimeLimit:2}
      player = AsciinemaPlayer.create({data},container,{autoPlay:true,fit:'both',...timing})
    }
  } catch(error) { container.textContent = error.message }
}

function mediaButton(item) {
  const button = document.createElement('button')
  button.type = 'button'
  button.className = 'btn btn-link p-0 ms-2 lh-1 align-baseline'
  const icon = document.createElement('i')
  icon.className = item.diffID ? 'bi bi-file-diff' : 'bi bi-play-circle'
  button.append(icon)
  button.title = item.diffID ? tr('文件差异','File diff')+' · '+item.path :
    tr('终端回放','Replay')+(item.truncated ? tr('（部分）',' (partial)') : '')+' · '+dateText(item.time)
  button.setAttribute('aria-label',button.title)
  button.setAttribute('aria-controls','mediaPanel')
  button.setAttribute('aria-expanded','false')
  button.onclick = ()=>{
    if (mediaTrigger===button) return closeMedia()
    closeMedia()
    mediaTrigger = button
    button.setAttribute('aria-expanded','true')
    byId('mediaTitle').textContent = button.title
    byId('mediaPanel').hidden = false
    button.scrollIntoView({block:'nearest'})
    renderMedia(item)
  }
  return button
}

function commandList(box,heading,entries,media) {
  const casts = media.filter(x=>x.msg==='terminal replay saved')
  const markers = new Map(media.filter(x=>x.msg==='terminal program started').map(x=>[x.commandID,x]))
  const diffs = new Map(media.filter(x=>x.diffID && x.commandID).map(x=>[x.commandID,x]))
  const legacy = new Map()
  let last
  for (const entry of entries) {
    if (entry.command) last = entry
    if (entry.diffID && !entry.commandID && last && /^(?:\S*\/)?vi[m]?\s/.test(last.command) &&
        last.command.endsWith(' '+entry.path)) legacy.set(last,entry)
  }
  for (const item of casts) heading.append(mediaButton(item))
  for (const item of entries) {
    if (item.diffID && !item.commandID && ![...legacy.values()].includes(item)) heading.append(mediaButton(item))
  }
  const output = document.createElement('div')
  output.className = 'bg-dark font-monospace rounded p-3'
  output.dataset.bsTheme = 'dark'
  for (const item of entries) {
    if (!item.command) continue
    const row = document.createElement('div')
    row.className = 'd-flex align-items-baseline gap-3 py-1'
    const time = document.createElement('time')
    time.className = 'text-white-50 small text-nowrap'
    time.dateTime = item.time
    time.textContent = dateText(item.time).slice(-8)
    time.title = [dateText(item.time),item.source,item.connection].filter(Boolean).join(' · ')
    const body = document.createElement('div')
    body.className = 'text-break'
    const code = document.createElement('code')
    code.className = 'text-info'
    code.textContent = item.command
    body.append(code)
    const diff = diffs.get(item.commandID) || legacy.get(item)
    const marker = markers.get(item.commandID)
    if (diff) body.append(mediaButton(diff))
    else if (marker) {
      const cast = casts.find(x=>x.replayID===marker.replayID)
      if (cast) body.append(mediaButton({...cast,offset:marker.offset}))
    } else if (!item.commandID && casts.length===1 && (item.input==='exec' ||
      /^(?:\S*\/)?(?:vi|vim|nvim|nano|less|top|htop)(?:\s|$)/.test(item.command))) {
      body.append(mediaButton(casts[0]))
    }
    row.append(time,body)
    output.append(row)
  }
  box.append(heading)
  if (output.childElementCount) box.append(output)
}

async function showAudit(event,page=1) {
  if (!event.connection) {
    show(eventLabel(event.msg),true)
    byId('fields').append(auditFields(event))
    return
  }
  const count = event.connections?.length
  const title = count ? tr(count+' 次连接',count+' connections')+' · '+tr('最近一次 ','Latest ')+dateText(event.time)
    : tr('会话详情','Session details')+' · '+dateText(event.time)
  clearSession()
  const dialog = byId('sessionDialog')
  dialog.state.title = title
  dialog.show()
  const fields = byId('sessionList')
  const box = document.createElement('div')
  fields.append(box)
  try {
    const pagesize = count ? 500 : 100
    const params = new URLSearchParams({page,pagesize})
    for (const id of event.connections || [event.connection]) params.append('connection',id)
    const result = await (await request('audit?'+params)).json()
    if (!box.isConnected) return
    const entries = result.lines.map(line=>JSON.parse(line))
    const commands = entries.filter(entry=>entry.command)
    const heading = document.createElement('h6')
    const missing = entries.filter(entry=>entry.msg==='terminal input could not be reconstructed')
    heading.textContent = [result.total>pagesize && tr('本页','This page'),commandCount(commands.length,missing.length)].filter(Boolean).join(' · ')
    commandList(box,heading,entries,result.media || [])
    if (missing.length) {
      const note = document.createElement('p')
      note.className='text-warning-emphasis'
      note.textContent=tr('部分输入无法确认，命令清单可能不完整。','Some input could not be verified. The list may be incomplete.')
      box.append(note)
    }
    for (const entry of entries) {
      if (entry.command || entry.diffID || ['session opened','session closed','terminal program started',
        'terminal replay saved','terminal input could not be reconstructed'].includes(entry.msg) ||
        (entry.msg==='session exit' && entry.status===0)) continue
      const detail = document.createElement('details')
      const summary = document.createElement('summary')
      summary.textContent = [dateText(entry.time),eventLabel(entry.msg),entry.path || entry.command || entry.status].filter(v=>v!=null).join(' · ')
      const {operator,operatorID,node,nodeID,source,key,connection,msg,time,level,temporary,...extra} = entry
      detail.append(summary,auditFields(extra))
      if (event.msg==='file transfer' && event.time===entry.time) detail.open=true
      box.append(detail)
    }
    for (const [label,number] of [[tr('上一页','Previous'),page-1],[tr('下一页','Next'),page+1]]) {
      if (number<1 || number>Math.ceil(result.total/pagesize)) continue
      const button = document.createElement('button')
      button.type = 'button'
      button.className = 'btn btn-link'
      button.textContent = label
      button.onclick = ()=>showAudit(event,number)
      box.append(button)
    }
  } catch(error) { box.textContent = error.message }
}

async function loadItems(section, serial) {
  if (section === 'keys') {
    const keys = await (await request('keys')).json()
    if (serial !== generation) return []
    apiKeys = Object.fromEntries(keys.map(key=>[key.id,key]))
    return keys.map(key=>row(key.id,[key.name,key.id,key.scopes.join(' · ')]))
  }
  const [response,activityResponse] = await Promise.all([request('policy'),request('activity')])
  const snapshot = await response.json()
  const activity = await activityResponse.json()
  if (serial !== generation) return []
  revision = response.headers.get('ETag')
  policy = snapshot.policy
  tunnelVersion = response.headers.get('X-Jump-Tunnels')
  temporary = onlineTunnels(snapshot)
  for (const name of ['nodes','operators','groups']) policy[name] ??= {}
  workspace.group = Object.hasOwn(policy.groups,Hash.jumpGroup) ? Hash.jumpGroup : null
  if (Hash.jumpGroup && !workspace.group) Hash.jumpGroup = ''
  workspace.command = policy.groups[workspace.group]?.allowTemporary
    ? fixedCommand + " -s -- '" + workspace.group + "'" : fixedCommand
  workspace.groups = [{id:0,name:null,label:tr('全部','All'),icon:'collection'},
    ...Object.keys(policy.groups).sort((a,b)=>policy.groups[a].name.localeCompare(policy.groups[b].name,'zh-CN',{numeric:true}) || a.localeCompare(b)).map(name=>({id:name,name,label:policy.groups[name].name,icon:'folder'}))]
  if (section === 'accounts') {
    const accounts = me.admin ? await (await request('accounts')).json() : {}
    if (serial !== generation) return []
    policy.accounts = accounts
    policy.accounts[me.id] = me
    return Object.entries(policy.accounts).map(([id,user])=>row(id,[user.name,id,user.admin ? tr('全部','All') :
      (user.groups || Object.keys(policy.groups)).map(g=>policy.groups[g]?.name).filter(Boolean).join('、')]))
  }
  lastActivity = activity
  return connectionRows(section,snapshot,activity)
}

function connectionRows(section,snapshot,activity) {
  const rows = []
  const peers = new Map()
  for (const [node,users] of Object.entries(snapshot.active || {})) {
    for (const [user,count] of Object.entries(users)) {
      const id = section==='nodes' ? node : user
      const label = section==='nodes' ? policy.operators[user]?.name || user :
        policy.nodes[node]?.name || temporary[node]?.name || node
      const entry = peers.get(id) || {count:0,names:[]}
      entry.count += count
      entry.names.push((temporary[node] && section==='operators' ? '⏳ ' : '')+label+(count>1 ? ' ×'+count : ''))
      peers.set(id,entry)
    }
  }
  for (const [name,item] of Object.entries(section === 'nodes' ? {...policy.nodes,...temporary} : policy[section])) {
    const once = section === 'nodes' && temporary[name]
    if (workspace.group && once?.groupId !== workspace.group && !policy.groups[workspace.group][section]?.includes(name)) continue
    const history = activity[section]?.[name] || activity[section]?.[item.name] || {}
    const membership = policy.groups[once?.groupId]?.name || Object.keys(policy.groups).filter(group=>policy.groups[group][section]?.includes(name)).map(g=>policy.groups[g].name).join('、')
    const values = section === 'nodes'
      ? [once && item.name ? item.name + " · " + name : item.name || name,(once ? tr('⏳ 临时 · ','⏳ Temporary · ') : '') + (snapshot.online[name] ? tr('在线','Online') : tr('离线','Offline')),item.account,membership]
      : [item.name,String(item.publicKeys?.length || 0),membership]
    values.push(dateText(history.connected),history.ip,section === 'nodes' ? policy.operators[history.user]?.name || history.user : policy.nodes[history.node]?.name || history.node,dateText(history.used))
    const peer = peers.get(name)
    const active = peer ? peer.count+' · '+peer.names.sort().join('、') : '0'
    values.splice(workspace.admin ? 0 : 1,0,active)
    rows.push(row(name,values))
  }
  return rows
}

function onlineTunnels(snapshot) {
  return Object.fromEntries(Object.entries(snapshot.temporary || {}).filter(([id])=>snapshot.online?.[id]))
}

function monitorConnections(serial,delay=100) {
  if (serial!==generation || document.hidden || !['nodes','operators'].includes(current)) return
  liveTimer = setTimeout(async ()=>{
    const controller = liveRequest = new AbortController()
    let next = 10000
    try {
      const watch = tunnelVersion ? '&watch='+encodeURIComponent(tunnelVersion) : ''
      const response = await request('policy?live=1'+watch,{signal:controller.signal})
      const snapshot = await response.json()
      if (serial!==generation || controller.signal.aborted) return
      if (response.headers.get('ETag')!==revision && !byId('editor').classList.contains('show')) return refresh()
      const version = response.headers.get('X-Jump-Tunnels')
      const changed = version!==tunnelVersion
      tunnelVersion = version
      temporary = onlineTunnels(snapshot)
      await workspace.source.setItems(connectionRows(current,snapshot,lastActivity))
      if (version) next = 150
      if (changed && Object.keys(temporary).length) {
        const activity = await (await request('activity',{signal:controller.signal})).json()
        if (serial!==generation || controller.signal.aborted) return
        lastActivity = activity
        await workspace.source.setItems(connectionRows(current,snapshot,activity))
      }
      byId('status').textContent = ''
    } catch(error) {
      if (serial===generation && !controller.signal.aborted) byId('status').textContent = error.message
    } finally {
      if (!controller.signal.aborted) monitorConnections(serial,next)
    }
  },delay)
}

function stopMonitor() {
  clearTimeout(liveTimer)
  liveRequest?.abort()
}

document.addEventListener('visibilitychange',()=>{
  stopMonitor()
  if (!document.hidden && !workspace.busy && lastActivity) {
    tunnelVersion = null
    monitorConnections(generation,0)
  }
})

async function refresh() {
  stopMonitor()
  const serial = ++generation
  current = ['accounts','operators','audit','keys'].includes(Hash.jumpPage) ? Hash.jumpPage : 'nodes'
  workspace.busy = true
  if (current === 'nodes') workspace.command = ''
  byId('status').textContent = ''
  filters.hidden = current !== 'audit'
  byId('mergeSessions').hidden = filters.elements.category.value!=='session'
  if (current === 'audit' && !filters.elements.day.value) filters.elements.day.value = localDay()
  byId('guide').hidden = current !== 'keys'
  const labels = pages[current].slice(1)
  if (['nodes','operators'].includes(current)) labels.splice(workspace.admin ? 0 : 1,0,'当前连接')
  const columns = labels.map((label,index)=>({name:'field'+index,label:translate(label)}))
  try {
    const options = current === 'audit' ? {load:loadAudit} :
      {items:await loadItems(current,serial),searchFields:columns.map(column=>column.name)}
    if (serial !== generation) return
    const previous = workspace.source
    workspace.columns = columns
    workspace.action = current === 'audit' ? {label:tr('查看','View'),icon:'eye'} :
      {label:tr('编辑','Edit'),icon:'pencil'}
    workspace.source = ListDataSource.create({...options,pagesize:25})
    previous.dispose()
    byId('records').state.searchdraft = ''
    monitorConnections(serial)
  } catch (error) {
    if (serial === generation) byId('status').textContent = error.message
  } finally {
    if (serial === generation) workspace.busy = false
  }
}

function save(next) {
  return request('policy', {method:'PUT',headers:{'Content-Type':'application/json','If-Match':revision},body:JSON.stringify(next)})
}

function field(label, name, value = '', multiline = false) {
  const wrapper = document.createElement('label')
  wrapper.className = 'd-block my-3'
  wrapper.textContent = translate(label)
  const input = document.createElement(multiline ? 'textarea' : 'input')
  input.className = 'form-control mt-1'
  input.name = name
  input.value = value
  if (multiline) input.rows = 5
  wrapper.append(input)
  byId('fields').append(wrapper)
  return input
}

function choices(label, name, values, selected = []) {
  const box = document.createElement('fieldset')
  box.className = 'mb-3'
  const legend = document.createElement('legend')
  legend.className = 'fs-6'
  legend.textContent = translate(label)
  box.append(legend)
  for (const value of values) {
    const option = document.createElement('label')
    option.className = 'me-3 text-break'
    const input = document.createElement('input')
    input.className = 'form-check-input me-1'
    input.type = 'checkbox'
    input.name = name
    input.value = value
    input.checked = selected?.includes(value)
    option.append(input, policy?.[name]?.[value]?.name || value)
    box.append(option)
  }
  byId('fields').append(box)
}

function show(title, readonly) {
  byId('editor').state.title = title
  clearEditor()
  byId('error').textContent = ''
  byId('submit').hidden = readonly
  byId('editor').show()
}

function details(title, value) {
  show(title, true)
  const input = field('内容', 'details', value, true)
  input.readOnly = true
  input.select()
}

function passwordField(optional) {
  const input = field(optional ? tr('新密码（留空不修改）','New password (optional)') : tr('新密码（至少 10 位）','New password (10+ characters)'), 'password')
  input.type = 'password'
  input.autocomplete = 'new-password'
  input.required = !optional
  input.minLength = 10
}

function mutate(path, method, value, action) {
  const headers = {'Content-Type':'application/json'}
  if (action) headers['X-Jump-Request'] = action
  return request(path,{method, headers, body:JSON.stringify(value)})
}

function edit(id, section = Hash.jumpPage) {
  const once = section === 'nodes' && temporary[id]
  const item = once || (id ? (section === 'keys' ? apiKeys[id] : policy[section][id]) : {})
  const self = section === 'password' || (section === 'accounts' && id === me.id)
  const title = self ? tr('修改密码','Change password') : item.name || id || (section === 'groups' ? tr('新增组','New group') : createLabel())
  show(title,false)
  if (self) passwordField(false)
  else {
    const name = field(pages[section][1],'name',item.name || id)
    name.required = true
    name.readOnly = (section === 'accounts' && !!id) || (section === 'nodes' && !once && !me.admin)
    if (section === 'nodes') {
      field('系统账号','account',item.account).readOnly = !!once || !me.admin
      if (once) {
        field('标识','alias',id).readOnly = true
        field(tr('无人使用时到期','Idle deadline'),'expires',once.expiresAt ? dateText(once.expiresAt) : tr('使用中','In use')).readOnly = true
      }
    } else if (section === 'groups') {
      const label = tr('允许临时注册（关闭会撤销本组临时通道）','Allow temporary registration (disabling revokes active tunnels)')
      choices(tr('临时节点','Temporary nodes'),'allowTemporary',[label],item.allowTemporary ? [label] : [])
      const replayLabel=tr('记录终端输出，并优先显示 vi/vim 文件差异（可能包含敏感内容）','Record terminal output and show vi/vim diffs first (may contain sensitive data)')
      choices(tr('终端回放','Replay'),'replay',[replayLabel],item.replay ? [replayLabel] : [])
      choices('人员','operators',Object.keys(policy.operators),item.operators)
      choices('节点','nodes',Object.keys(policy.nodes),item.nodes)
    } else if (section === 'operators') {
      field('SSH 公钥，每行一把','publicKeys',item.publicKeys?.join('\n'),true)
      if (!id) choices('访问组','groups',Object.keys(policy.groups),[workspace.group])
    } else if (section === 'accounts') {
      passwordField(!!id)
      choices(tr('可管理分组','Managed groups'),'groups',Object.keys(policy.groups),item.groups)
    } else {
      choices('权限','scopes',['read','audit','invite','write','admin'],item.scopes || ['read'])
      if (id) {
        const copy = document.createElement('button')
        copy.type = 'button'
        copy.className = 'btn btn-link'
        copy.disabled = !item.recoverable
        copy.textContent = item.recoverable ? tr('复制 API Key','Copy API key') : tr('旧密钥仅存摘要，无法复制','Legacy key cannot be recovered')
        copy.onclick = async ()=>{
          try {
            const response = await mutate('keys/'+id+'/reveal','POST',undefined,'keys')
            const {token} = await response.json()
            await navigator.clipboard.writeText(token)
            Toast.show(tr('API Key 已复制','API key copied'),{type:'success',buttons:[]})
          } catch(error) { byId('error').textContent = error.message }
        }
        byId('fields').append(copy)
      }
    }
  }
  byId('edit-form').onsubmit = async event => {
    event.preventDefault()
    const data = new FormData(event.target)
    const name = data.get('name')?.trim()
    const groups = data.getAll('groups')
    const password = data.get('password')
    byId('submit').disabled = true
    try {
      if (self) {
        await mutate('password','PUT',{password},'accounts')
        byId('editor').hide()
        Toast.show(tr('密码已更新，请用新密码重新登录','Sign in again with your new password'),{type:'success',buttons:[]})
        return
      }
      if (section === 'keys') {
        const response = await mutate(id?'keys/'+id:'keys',id?'PUT':'POST',{name,scopes:data.getAll('scopes')},'keys')
        if (id) byId('editor').hide()
        else details(tr('API Key 已创建','API key created'),(await response.json()).token)
      } else {
        if (section === 'accounts') await mutate(id ? 'accounts/'+id : 'accounts',id?'PUT':'POST',{name,password,groups},'accounts')
        else if (once) await mutate('temporary/'+id,'PUT',{name})
        else {
          const record = {...item,name}
          if (section === 'groups') Object.assign(record,{replay:data.has('replay'),allowTemporary:data.has('allowTemporary'),operators:data.getAll('operators'),nodes:data.getAll('nodes')})
          if (section === 'nodes') record.account = data.get('account').trim()
          if (section === 'operators') record.publicKeys = data.get('publicKeys').split('\n').map(line=>line.trim()).filter(Boolean)
          if (!id) await mutate(section,'POST',{...record,groups})
          else {
            const next = structuredClone(policy)
            next[section][id] = record
            await save(next)
          }
        }
        byId('editor').hide()
      }
      await refresh()
    } catch (error) { byId('error').textContent = error.message }
    finally { byId('submit').disabled = false }
  }
}

byId('examples').textContent = [
  tr('# 临时注册，使用开放分组的 12 位 ID','# Temporary registration using an enabled group ID'),
  fixedCommand + " -s -- '<groupId>'",
  'export JUMP_API="' + new URL('api/', location.href) + '"',
  'curl -fsS -H "Authorization: Bearer $JUMP_API_KEY" "${JUMP_API}groups"',
  'curl -fsS -H "Authorization: Bearer $JUMP_API_KEY" "${JUMP_API}register-command?groupId=<groupId>"',
  `curl -fsS -H "Authorization: Bearer $JUMP_API_KEY" -H "Content-Type: application/json" -d '{"name":"maintenance","allowTemporary":true}' "\${JUMP_API}groups"`,
  'curl -fsSi -H "Authorization: Bearer $JUMP_API_KEY" "${JUMP_API}policy"',
  'curl -fsS -H "Authorization: Bearer $JUMP_API_KEY" "${JUMP_API}audit"',
  'curl -fsS -X POST -H "Authorization: Bearer $JUMP_API_KEY" -H "X-Jump-Request: enroll" "${JUMP_API}invitations/<alias>"'
].join('\n')
byId('copy-guide').onclick = async () => {
  await navigator.clipboard.writeText(byId('guide').innerText)
  Toast.show(tr('接入指引已复制','Instructions copied'), {type:'success',buttons:[]})
}
window.addEventListener('hashchange', event => {
  if (event.newURL!==location.href) return
  byId('editor').hide()
  if (Hash.jumpPage==='audit') restoreAudit()
  if (me) refresh()
})
window.addEventListener('load', async ()=>{
  try {
    me = await (await request('me')).json()
    workspace.admin = me.admin
    if (!me.admin) {
      State.nav = State.nav.filter(item=>!['audit','keys'].includes(item.name))
      if (['audit','keys'].includes(Hash.jumpPage)) Hash.jumpPage='nodes'
    }
    if (Hash.jumpPage==='audit') restoreAudit()
    await refresh()
  } catch(error) { byId('status').textContent = error.message }
})
