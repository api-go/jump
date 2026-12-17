const byId = id => document.getElementById(id)
const vocabulary = {
  '节点':'Nodes','人员':'People','访问组':'Access groups','审计':'Audit','近期审计':'Audit history',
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
  paragraphs[0].textContent = 'Issue a key for each client. Store it in JUMP_API_KEY. The token is shown once. Use Bearer authentication.'
  paragraphs[1].textContent = 'read lists policy and status, audit reads events, invite issues enrollment links, write replaces the entire access policy.'
  paragraphs[2].textContent = 'Save the ETag from GET api/policy. PUT the complete policy object with If-Match and application/json. Reload and merge on 412. The admin scope grants account and API key management.'
}
let me
const pages = {
  accounts:['账号','名称','标识','访问组'],
  nodes: ['节点', '节点别名', '状态', '系统账号', '访问组', '最后连接时间', '客户端 IP', '最后使用者', '最后使用时间'],
  operators: ['人员', '姓名', '公钥数量', '访问组', '最后连接时间', '客户端 IP', '最后使用节点', '最后使用时间'],
  groups: ['访问组', '组名', '人员', '节点'],
  audit: ['近期审计', '时间', '事件', '操作者', '节点', '详情'],
  keys: ['API Key', '名称', '标识', '权限']
}
let current, revision, policy
let generation = 0
const filters = byId('filters')
const dateText = value => value ? new Date(value).toLocaleString('sv-SE',{dateStyle:'short',timeStyle:'short'}) : '—'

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
  workspace.group = name
  refresh()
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

function openRecord(item) {
  if (current === 'audit') details(tr('审计详情','Event'),JSON.stringify(item.event,null,2))
  else if (current === 'keys') removeSelected([item.id])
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

let auditFilters = {}
filters.onsubmit = event => {
  event.preventDefault()
  auditFilters = {}
  for (const [name,value] of new FormData(filters)) {
    if (!value) continue
    auditFilters[name] = ['from','until'].includes(name)
      ? new Date(value).getTime() + (name === 'until' ? 60000 : 0)
      : value.trim()
  }
  refresh()
}
filters.onreset = () => {
  auditFilters = {}
  queueMicrotask(refresh)
}

const eventNames = {
  'account changed':'后台账号变更','temporary renamed':'临时节点改名',
  'temporary enrolled':'临时节点登记','temporary expired':'临时节点过期','temporary revoked':'撤销临时节点',
  'node invitation issued':'签发节点邀请', 'node enrolled':'节点首次登记', 'node online':'反向连接上线',
  'node offline':'反向连接断开', 'node registration reset':'节点配置变更，重置连接',
  'access rejected':'SSH 入口拒绝', 'session rejected':'新会话授权拒绝', 'target connection failed':'目标 SSH 连接失败',
  'session opened':'目标会话建立', 'session exit':'目标进程退出', 'session closed':'会话通道关闭',
  'command requested':'远程命令请求', 'terminal line submitted':'交互终端提交命令',
  'terminal input could not be reconstructed':'终端输入无法还原', 'file open failed':'文件打开失败',
  'file transfer':'文件传输', 'file audit interrupted':'文件审计中断', 'policy changed':'访问策略变更',
  'policy write failed':'策略保存失败', 'API key changed':'API 密钥变更', 'API request':'API 调用',
  'admin listener stopped':'后台监听停止', 'jump stopped':'跳板停止', 'key migration failed':'密钥迁移失败'
}
const eventLabel = name => en ? name : eventNames[name] ?? name

async function loadAudit({page,pagesize,search},signal) {
  const query = new URLSearchParams({...auditFilters,page,pagesize,search})
  const result = await (await request('audit?' + query,{signal})).json()
  const events = filters.elements.event
  if (signal.aborted) return {rows:[],total:0}
  const draft = events.value
  const labels = result.events || []
  if (draft && !labels.includes(draft)) labels.push(draft)
  events.replaceChildren(new Option(tr('全部事件','All events'),''))
  for (const label of labels) events.add(new Option(eventLabel(label),label))
  events.value = draft
  const rows = result.lines.map((line,index) => {
    const event = JSON.parse(line)
    const item = row(index,[dateText(event.time),eventLabel(event.msg),event.operator || event.administrator || event.keyID,
      event.node,event.command || event.path || event.outcome])
    return {...item,event}
  })
  return {rows,total:result.total}
}

async function loadItems(section, serial) {
  if (section === 'keys') {
    const keys = await (await request('keys')).json()
    return keys.map(key=>row(key.id,[key.name,key.id,key.scopes.join(' · ')]))
  }
  const [response,activityResponse] = await Promise.all([request('policy'),request('activity')])
  const snapshot = await response.json()
  const activity = await activityResponse.json()
  if (serial !== generation) return []
  revision = response.headers.get('ETag')
  policy = snapshot.policy
  temporary = snapshot.temporary || {}
  for (const name of ['nodes','operators','groups']) policy[name] ??= {}
  if (!Object.hasOwn(policy.groups,workspace.group)) workspace.group = null
  workspace.command = policy.groups[workspace.group]?.allowTemporary
    ? fixedCommand + " -s -- '" + workspace.group + "'" : fixedCommand
  workspace.groups = [{id:0,name:null,label:tr('全部','All'),icon:'collection'},
    ...Object.keys(policy.groups).map(name=>({id:name,name,label:policy.groups[name].name,icon:'folder'}))]
  if (section === 'accounts') {
    const accounts = me.admin ? await (await request('accounts')).json() : {}
    if (serial !== generation) return []
    policy.accounts = accounts
    policy.accounts[me.id] = me
    return Object.entries(policy.accounts).map(([id,user])=>row(id,[user.name,id,user.admin ? tr('全部','All') :
      (user.groups || Object.keys(policy.groups)).map(g=>policy.groups[g]?.name).filter(Boolean).join('、')]))
  }
  const rows = []
  for (const [name,item] of Object.entries(section === 'nodes' ? {...policy.nodes,...temporary} : policy[section])) {
    const once = section === 'nodes' && temporary[name]
    if (workspace.group && once?.groupId !== workspace.group && !policy.groups[workspace.group][section]?.includes(name)) continue
    const history = activity[section]?.[name] || activity[section]?.[item.name] || {}
    const membership = policy.groups[once?.groupId]?.name || Object.keys(policy.groups).filter(group=>policy.groups[group][section]?.includes(name)).map(g=>policy.groups[g].name).join('、')
    const values = section === 'nodes'
      ? [once && item.name ? item.name + " · " + name : item.name || name,(once ? tr('临时 · ','Temporary · ') : '') + (snapshot.online[name] ? tr('在线','Online') : tr('离线','Offline')),item.account,membership]
      : [item.name,String(item.publicKeys?.length || 0),membership]
    values.push(dateText(history.connected),history.ip,section === 'nodes' ? policy.operators[history.user]?.name || history.user : policy.nodes[history.node]?.name || history.node,dateText(history.used))
    rows.push(row(name,values))
  }
  return rows
}

async function refresh() {
  const serial = ++generation
  current = ['accounts','operators','audit','keys'].includes(Hash.jumpPage) ? Hash.jumpPage : 'nodes'
  workspace.busy = true
  if (current === 'nodes') workspace.command = ''
  byId('status').textContent = ''
  filters.hidden = current !== 'audit'
  byId('guide').hidden = current !== 'keys'
  const columns = pages[current].slice(1).map((label,index)=>({name:'field'+index,label:translate(label)}))
  try {
    const options = current === 'audit' ? {load:loadAudit} :
      {items:await loadItems(current,serial),searchFields:columns.map(column=>column.name)}
    if (serial !== generation) return
    const previous = workspace.source
    workspace.columns = columns
    workspace.action = current === 'audit' ? {label:tr('查看','View'),icon:'eye'} :
      current === 'keys' ? {label:tr('撤销','Revoke'),icon:'trash'} : {label:tr('编辑','Edit'),icon:'pencil'}
    workspace.source = ListDataSource.create({...options,pagesize:25})
    previous.dispose()
    byId('records').state.searchdraft = ''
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
  byId('fields').replaceChildren()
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
  const item = once || (id ? policy[section][id] : {})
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
      choices('人员','operators',Object.keys(policy.operators),item.operators)
      choices('节点','nodes',Object.keys(policy.nodes),item.nodes)
    } else if (section === 'operators') {
      field('SSH 公钥，每行一把','publicKeys',item.publicKeys?.join('\n'),true)
      if (!id) choices('访问组','groups',Object.keys(policy.groups),[workspace.group])
    } else if (section === 'accounts') {
      passwordField(!!id)
      choices(tr('可管理分组','Managed groups'),'groups',Object.keys(policy.groups),item.groups)
    } else choices('权限','scopes',['read','audit','invite','write','admin'],['read'])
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
        const response = await mutate('keys','POST',{name,scopes:data.getAll('scopes')},'keys')
        details('请立即保存密钥，仅显示一次',(await response.json()).token)
      } else {
        if (section === 'accounts') await mutate(id ? 'accounts/'+id : 'accounts',id?'PUT':'POST',{name,password,groups},'accounts')
        else if (once) await mutate('temporary/'+id,'PUT',{name})
        else {
          const record = {...item,name}
          if (section === 'groups') Object.assign(record,{allowTemporary:data.has('allowTemporary'),operators:data.getAll('operators'),nodes:data.getAll('nodes')})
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
window.addEventListener('hashchange', () => {
  byId('editor').hide()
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
    await refresh()
  } catch(error) { byId('status').textContent = error.message }
})
