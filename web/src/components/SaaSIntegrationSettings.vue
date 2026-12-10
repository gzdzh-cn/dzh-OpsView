<script setup lang="ts">
import RefreshButton from './RefreshButton.vue'
import { confirmAction } from '../lib/confirm'
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, errorText, post, put } from '../lib/api'
import AppDialog from './AppDialog.vue'
import LoadingContent from './LoadingContent.vue'
import SaaSConnectionList from './SaaSConnectionList.vue'

type Identity = { id: string; managed: boolean; scopes: string[] }
type Settings = { bound_pairing?:boolean; enabled:boolean; listen:string; endpoint:string; sources:string[]; domains:string[]; exact_domains:string[]; publish:boolean; version:number; node:string; identities:Identity[]; listening:boolean; previous_listen?:string; previous_endpoint?:string; previous_listening?:boolean; endpoint_pending?:string[]; legacy_runtime?:boolean; acme_terms_accepted?:boolean; ingress_addresses?:string[] }
const state=ref<Settings>(), draft=ref({enabled:false,listenHost:'127.0.0.1',port:19447,endpoint:'',sources:'',domains:'',exact:'',publish:false,acmeTerms:false,ingress:''})
const loading=ref(false), busy=ref(false), error=ref(''), formError=ref('')
const action=ref<'save'|'generate'|'revoke'|'retire'|''>('')
const grant=ref('read'), principal=ref(''), password=ref(''), code=ref(''), credential=ref('')
const open=ref(false)
const words=(s:string)=>s.trim().split(/[\s,，]+/).filter(Boolean)
const legacy= computed(()=>state.value?.identities ?? [])
function update(result:Settings){
  const listen = result.listen.match(/^(.*):(\d+)$/)
  state.value=result
  draft.value={enabled:result.enabled,listenHost:listen?.[1]?.replace(/^\[|\]$/g,'')||'127.0.0.1',port:Number(listen?.[2])||19447,endpoint:result.endpoint||'',sources:(result.sources||[]).join('\n'),domains:(result.domains||[]).join('\n'),exact:(result.exact_domains||[]).join('\n'),publish:result.publish,acmeTerms:!!result.acme_terms_accepted,ingress:(result.ingress_addresses||[]).join('\n')}
}
async function load(reset=true){
  loading.value=true
  error.value=''
  try{const result=await api<Settings>('/settings/saas');if(reset)update(result);else state.value=result}
  catch(e){error.value=errorText(e)}
  finally{loading.value=false}
}
const termsPath = '/settings/saas/certificate-authorization'
const termsAccepted = ref<boolean>()
const termsError = ref('')
const termsBusy = ref(false)
async function loadTerms() {
  termsBusy.value = true
  termsError.value = ''
  try {
    termsAccepted.value = (await api<{ accepted: boolean }>(termsPath)).accepted
  } catch (err) {
    termsError.value = errorText(err)
  } finally {
    termsBusy.value = false
  }
}
async function saveTerms() {
  if (termsBusy.value || termsAccepted.value === undefined) return
  termsBusy.value = true
  termsError.value = ''
  const accepted = !termsAccepted.value
  try {
    await confirmAction(
      accepted
        ? '同意 Let’s Encrypt 订户协议，并允许受管 SaaS 站点自动申请及续期证书？'
        : '撤销后，受管 SaaS 站点的后续自动申请和续期将暂停，现有证书继续使用。确认撤销？',
      'SaaS 证书申请授权',
      { confirmButtonText: accepted ? '确认授权' : '撤销授权', cancelButtonText: '取消' },
    )
    termsAccepted.value = (await put<{ accepted: boolean }>(termsPath, { accepted })).accepted
  } catch (err) {
    if (err !== 'cancel' && err !== 'close') termsError.value = errorText(err)
  } finally {
    termsBusy.value = false
  }
}
onMounted(() => {
  void load()
  void loadTerms()
})

function show(kind:'save'|'generate'|'revoke'|'retire',id=''){
  action.value=kind;principal.value=id;grant.value=id?'adopt':'read';password.value='';code.value='';credential.value='';formError.value='';open.value=true
}
function close(){open.value=false;password.value='';code.value='';credential.value='';formError.value=''}
async function submit(){
  if(!state.value||busy.value)return
  const auth={password:password.value,code:code.value}
  busy.value=true;formError.value=''
  try{
    if(action.value==='save'){
      const f=draft.value
      const host=f.listenHost.trim()
      const result=await put<Settings>('/settings/saas',{...auth,enabled:f.enabled,listen:(host.includes(':')?'['+host+']':host)+':'+f.port,endpoint:f.endpoint.trim(),sources:words(f.sources),domains:words(f.domains),exact_domains:words(f.exact),publish:f.publish,acme_terms_accepted:f.acmeTerms,ingress_addresses:words(f.ingress),version:state.value.version})
      update(result);close();ElMessage.success('SaaS 配置已保存')
    }else if(action.value==='generate'){
      const result=await post<{credential:string}>('/settings/saas/credentials',{...auth,action:'generate',mode:grant.value,principal:principal.value})
      credential.value=result.credential
    }else if(action.value==='revoke'){
      await post('/settings/saas/credentials',{...auth,action:'revoke',principal:principal.value});close();await load(false)
    }else if(action.value==='retire'){
      update(await post<Settings>('/settings/saas/credentials',{...auth,action:'retire',version:state.value.version}))
      close();ElMessage.success('旧监听已关闭')
    }
  }catch(e){formError.value=errorText(e)}
  finally{password.value='';code.value='';busy.value=false}
}
async function copy(){
  try{await navigator.clipboard.writeText(credential.value);ElMessage.success('已复制连接凭证')}
  catch{formError.value='无法访问剪贴板，请选中文字手动复制'}
}
</script>

<template>
  <el-alert v-if="error" :title="error" type="error" :closable="false"><el-button link @click="load()">重试</el-button></el-alert>
  <LoadingContent :busy="loading" :ready="!!state">
    <SaaSConnectionList v-if="state?.bound_pairing" :legacy-identities="state.enabled ? legacy : []" />
    <section v-if="state && (!state.bound_pairing || state.enabled)" class="surface settings-surface">
      <el-alert v-if="state.previous_listen" type="info" :closable="false" show-icon title="入口切换待核对">
        <p>旧入口：{{state.previous_endpoint}}（{{state.previous_listen}}，{{state.previous_listening?'监听中':'未监听'}}）</p>
        <p>新入口：{{state.endpoint}}（{{state.listening?'监听中':'未监听'}}）。请在 SaaS 部署管理中核验新入口，完成后刷新。</p>
        <RefreshButton label="刷新状态" :run="() => load(false)" />
        <el-button type="warning" :disabled="!state.listening||!!state.endpoint_pending?.length" @click="show('retire')">关闭旧监听</el-button>
      </el-alert>
      <el-form label-position="top" :disabled="busy" @submit.prevent="show('save')">
        <h3 v-if="state.bound_pairing">旧版对接设置</h3>
        <el-form-item label="专项对接"><el-switch v-model="draft.enabled" active-text="开启" inactive-text="关闭" /></el-form-item>
        <div class="integration-columns">
          <el-form-item label="本机监听 IP"><el-input v-model="draft.listenHost" /></el-form-item>
          <el-form-item label="本机监听端口"><el-input-number v-model="draft.port" :min="1024" :max="65535" :precision="0" /></el-form-item>
        </div>
        <el-form-item label="SaaS 可达地址">
          <el-input v-model="draft.endpoint" placeholder="https://node.example.com:19447" />
          <p class="form-help">使用端口转发时，填写 SaaS 实际访问的 HTTPS 地址。防火墙只放行下列来源。</p>
        </el-form-item>
        <el-form-item label="允许的 SaaS 来源 IP / CIDR">
          <el-input v-model="draft.sources" type="textarea" :rows="2" placeholder="每行一个来源。经本机 TCP 转发时填实际连接来源。" />
        </el-form-item>
        <el-form-item label="允许发布"><el-switch v-model="draft.publish" /></el-form-item>
        <div v-if="draft.publish" class="integration-columns">
          <el-form-item label="允许的域名后缀"><el-input v-model="draft.domains" type="textarea" :rows="2" /></el-form-item>
          <el-form-item label="允许的完整域名"><el-input v-model="draft.exact" type="textarea" :rows="2" /></el-form-item>
        </div>
        <template v-if="draft.publish&&!state?.legacy_runtime">
          <div class="integration-columns">
            <el-form-item label="企业站入口 IP"><el-input v-model="draft.ingress" type="textarea" :rows="2" /></el-form-item>
            <el-form-item label="证书申请邮箱"><router-link to="/settings?tab=common">前往常用设置</router-link></el-form-item>
          </div>
          <el-form-item><el-checkbox v-model="draft.acmeTerms">同意 Let's Encrypt 订户协议</el-checkbox></el-form-item>
          <p class="form-help">更改发布运行设置前，请先关闭 SaaS 对接。已经部署的网站继续服务。</p>
        </template>
        <el-button type="primary" native-type="submit">保存配置</el-button>
      </el-form>
    </section>
    <section v-if="state && (!state.bound_pairing || state.enabled)" class="surface settings-surface integrations-identities">
      <div class="integration-title">
        <strong>机器身份</strong>
        <el-button type="primary" :disabled="!state.listening||!state.endpoint||!state.sources?.length" @click="show('generate')">生成连接凭证</el-button>
      </div>
      <el-empty v-if="!legacy.length" :image-size="48" description="尚未配对" />
      <div v-for="row in legacy" :key="row.id" class="integration-identity">
        <span><strong>{{row.id}}</strong><small>{{row.scopes.includes('release.activate')?'发布管理':'仅查看'}} · {{row.managed?'面板管理':'运维档案'}}</small></span>
        <div>
          <el-button link type="primary" :disabled="!state.listening||!state.endpoint||!state.sources?.length" @click="show('generate',row.id)">生成原身份接入凭证</el-button>
          <el-button v-if="row.managed" link type="danger" @click="show('revoke',row.id)">撤销</el-button>
        </div>
      </div>
    </section>
    <section v-if="state?.bound_pairing" class="surface settings-surface integrations-identities">
      <div class="integration-title">
        <strong>证书申请授权</strong>
        <el-button v-if="termsAccepted !== undefined" :loading="termsBusy" @click="saveTerms">
          {{ termsAccepted ? '撤销授权' : '确认授权' }}
        </el-button>
      </div>
      <p class="form-help">
        {{ termsAccepted === undefined ? '受管 SaaS 站点自动申请及续期证书' : termsAccepted ? '已授权受管 SaaS 站点自动申请及续期证书。' : '尚未授权受管 SaaS 站点自动申请及续期证书。' }}
        <a href="https://letsencrypt.org/repository/" target="_blank" rel="noopener">Let’s Encrypt 订户协议</a>
      </p>
      <el-alert v-if="termsError" :title="termsError" type="error" :closable="false">
        <el-button link @click="loadTerms">重试</el-button>
      </el-alert>
    </section>
  </LoadingContent>
  <AppDialog v-model="open" size="small" :title="action==='save'?'保存 SaaS 配置':action==='revoke'?'撤销机器身份':action==='retire'?'关闭旧监听':'生成连接凭证'" :close-on-click-modal="false" :show-close="!busy" :close-on-press-escape="!busy" @closed="close">
    <el-alert v-if="formError" :title="formError" type="error" :closable="false" />
    <template v-if="credential">
      <p>凭证仅显示一次，首次兑换有效期为 10 分钟。请复制到 SaaS 的部署管理。</p>
      <el-input :model-value="credential" type="textarea" :rows="5" readonly aria-label="SaaS 连接凭证" />
    </template>
    <el-form v-else id="opsview-saas-auth" label-position="top" :disabled="busy" @submit.prevent="submit">
      <el-form-item v-if="action==='generate'&&!principal" label="权限">
        <el-radio-group v-model="grant"><el-radio value="read">仅查看</el-radio><el-radio value="publish" :disabled="!state?.publish||!(state.domains?.length||state.exact_domains?.length)">发布管理</el-radio></el-radio-group>
      </el-form-item>
      <p v-if="action==='revoke'">撤销后，该身份将无法管理站点，已上线网站继续运行。</p>
      <p v-else-if="action==='retire'">确认已核对 SaaS 的节点连接。关闭后部署任务通过新入口访问。</p>
      <p v-else-if="principal">SaaS 必须持有原身份的证书，才能用此凭证完成接入。</p>
      <el-form-item label="管理员密码" required><el-input v-model="password" type="password" autocomplete="current-password" /></el-form-item>
      <el-form-item label="双因素验证码（如已启用）"><el-input v-model="code" inputmode="numeric" autocomplete="one-time-code" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button :disabled="busy" @click="close">{{credential?'关闭':'取消'}}</el-button>
      <el-button v-if="credential" type="primary" @click="copy">复制凭证</el-button>
      <el-button v-else native-type="submit" form="opsview-saas-auth" :type="action==='revoke'?'danger':'primary'" :disabled="!password" :loading="busy">确认</el-button>
    </template>
  </AppDialog>
</template>

<style scoped>
.integration-columns { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px; }
.integrations-identities { margin-top:12px; }
.integration-title,.integration-identity { display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; }
.integration-identity { border-top:1px solid var(--el-border-color-lighter); padding:8px 0; margin-top:8px; overflow-wrap:anywhere; }
.integration-identity small { display:block; color:var(--el-text-color-secondary); }
@media(max-width:550px){.integration-columns{grid-template-columns:minmax(0,1fr);gap:0}}
</style>
