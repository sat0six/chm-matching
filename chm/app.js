'use strict';

// ============================================================
//  PASSWORD GATE
//  ★ パスワード変更方法:
//    1. ブラウザのコンソールで以下を実行:
//       crypto.subtle.digest('SHA-256', new TextEncoder().encode('新しいパスワード'))
//         .then(b => console.log([...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('')))
//    2. 表示されたハッシュ値で APP_PASSWORD_HASH を書き換えてください
// ============================================================
// 現在のパスワード: clanhome0063 のSHA-256ハッシュ
const APP_PASSWORD_HASH = 'c5f6e74375faeb1b4fa2e2da15efec105574ecd8f9f9e3770b507f08cc692194';

// ブルートフォース対策
const AUTH_MAX_ATTEMPTS = 5;   // 最大試行回数
const AUTH_LOCKOUT_SEC  = 30;  // ロック時間（秒）
let authAttempts = 0;
let authLockedUntil = 0;

async function hashPassword(str){
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map(x=>x.toString(16).padStart(2,'0')).join('');
}

(function(){
  const gate = document.getElementById('pw-gate');
  // パスワード画面表示中はbodyにpw-activeクラスを付与
  document.body.classList.add('pw-active');
  if(sessionStorage.getItem('chm_auth') === '1'){
    gate.style.display = 'none';
    document.body.classList.remove('pw-active');
  }
  document.getElementById('pw-input').addEventListener('keydown', e => {
    if(e.key === 'Enter') checkPassword();
  });
  setTimeout(() => document.getElementById('pw-input').focus(), 100);
})();

async function checkPassword(){
  const now = Date.now();
  const inputEl = document.getElementById('pw-input');
  const errEl   = document.getElementById('pw-error');
  const btn      = document.querySelector('.pw-btn');

  // ロック中チェック
  if(now < authLockedUntil){
    const remaining = Math.ceil((authLockedUntil - now) / 1000);
    errEl.textContent = `試行回数が上限を超えました。${remaining}秒後に再試行してください`;
    errEl.style.display = 'block';
    return;
  }

  const input = inputEl.value;
  inputEl.value = '';
  const hash = await hashPassword(input);

  if(hash === APP_PASSWORD_HASH){
    authAttempts = 0;
    sessionStorage.setItem('chm_auth', '1');
    document.getElementById('pw-gate').style.display = 'none';
    document.body.classList.remove('pw-active');
  } else {
    authAttempts++;
    if(authAttempts >= AUTH_MAX_ATTEMPTS){
      authLockedUntil = Date.now() + AUTH_LOCKOUT_SEC * 1000;
      errEl.textContent = `${AUTH_MAX_ATTEMPTS}回失敗しました。${AUTH_LOCKOUT_SEC}秒間ロックされます`;
      btn.disabled = true;
      setTimeout(()=>{
        authAttempts = 0;
        authLockedUntil = 0;
        btn.disabled = false;
        errEl.style.display = 'none';
      }, AUTH_LOCKOUT_SEC * 1000);
    } else {
      const remaining = AUTH_MAX_ATTEMPTS - authAttempts;
      errEl.textContent = `パスワードが違います（残り${remaining}回）`;
    }
    errEl.style.display = 'block';
    inputEl.classList.remove('shake');
    void inputEl.offsetWidth;
    inputEl.classList.add('shake');
    inputEl.focus();
  }
}

// ============================================================
//  SECURITY UTILITIES
// ============================================================

// XSSサニタイズ: HTMLに埋め込む前に必ず通す
function h(str){
  if(str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g,'&amp;')
    .replace(/</g,'&lt;')
    .replace(/>/g,'&gt;')
    .replace(/"/g,'&quot;')
    .replace(/'/g,'&#x27;')
    .replace(/\//g,'&#x2F;');
}

// URL安全チェック: http/https のみ許可
function safeUrl(url){
  if(!url) return '';
  try {
    const u = new URL(url);
    if(u.protocol === 'http:' || u.protocol === 'https:') return url;
  } catch(e) {}
  return '';
}

// ============================================================
//  ENCRYPTED STORAGE
//  個人情報をAES-GCMで暗号化してlocalStorageに保存
// ============================================================
const STORAGE_KEY  = 'jci_settings_v6';
const STORAGE_SALT = 'CHM-SALT-v1'; // ソルト（固定）

async function deriveKey(){
  // セッション中は同じキーを再利用
  if(deriveKey._cached) return deriveKey._cached;
  const sessionId = sessionStorage.getItem('chm_auth') || 'default';
  const keyMaterial = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(sessionId + STORAGE_SALT),
    'PBKDF2', false, ['deriveKey']
  );
  const key = await crypto.subtle.deriveKey(
    { name:'PBKDF2', salt:new TextEncoder().encode(STORAGE_SALT), iterations:100000, hash:'SHA-256' },
    keyMaterial,
    { name:'AES-GCM', length:256 },
    false, ['encrypt','decrypt']
  );
  deriveKey._cached = key;
  return key;
}

async function encryptedSave(data){
  try{
    const key = await deriveKey();
    const iv  = crypto.getRandomValues(new Uint8Array(12));
    const enc = await crypto.subtle.encrypt(
      { name:'AES-GCM', iv },
      key,
      new TextEncoder().encode(JSON.stringify(data))
    );
    const payload = {
      iv:  btoa(String.fromCharCode(...iv)),
      data:btoa(String.fromCharCode(...new Uint8Array(enc)))
    };
    localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
  }catch(e){ console.warn('暗号化保存失敗:', e); }
}

async function encryptedLoad(){
  try{
    const raw = localStorage.getItem(STORAGE_KEY);
    if(!raw) return null;
    const payload = JSON.parse(raw);
    // 旧バージョン（平文JSON）の互換処理
    if(!payload.iv) return payload;
    const key  = await deriveKey();
    const iv   = new Uint8Array([...atob(payload.iv)].map(c=>c.charCodeAt(0)));
    const data = new Uint8Array([...atob(payload.data)].map(c=>c.charCodeAt(0)));
    const dec  = await crypto.subtle.decrypt({ name:'AES-GCM', iv }, key, data);
    return JSON.parse(new TextDecoder().decode(dec));
  }catch(e){
    console.warn('復号失敗（旧データの可能性）:', e);
    return null;
  }
}

// ============================================================
//  DATA
// ============================================================
let buyers = [];
let sellers = [];
let deals = [];
let notifHistory = [];
let notifiedPairs = new Set();
let notifTargets = [];
let ejsCfg = { publicKey:'', serviceId:'', templateId:'' };
let gasCfg = { webAppUrl:'', pollingInterval:5 };
let pollingTimer = null;
const sortState = {buyer:{col:null,dir:1},seller:{col:null,dir:1}};

// ============================================================
//  INIT
// ============================================================
(function init(){
  loadSettings(); // 内部で非同期処理・UIレンダリングまで行う
})();

// ============================================================
//  SETTINGS
// ============================================================
function loadSettings(){
  // 非同期版に委譲（後方互換のため同期関数名は維持）
  loadSettingsAsync();
}

async function loadSettingsAsync(){
  try{
    const p = await encryptedLoad();
    if(p){
      Object.assign(ejsCfg, p.ejsCfg||{});
      Object.assign(gasCfg, p.gasCfg||{});
      notifTargets = p.notifTargets||[];
      notifHistory = p.notifHistory||[];
      if(p.notifiedPairs) notifiedPairs = new Set(p.notifiedPairs);
      if(p.buyers && p.buyers.length) buyers = p.buyers;
      if(p.sellers && p.sellers.length) sellers = p.sellers;
      if(p.deals) deals = p.deals;
    }
  }catch(e){}
  if(!notifTargets.length) notifTargets = [{name:'担当者A',email:''}];
  updateStats();
  renderBuyerTable();
  renderSellerTable();
  initNotifTargets();
  if(gasCfg.webAppUrl && gasCfg.pollingInterval > 0) startPolling();
  updateSheetsStatus();
}

function saveSettings(){
  const pub  = document.getElementById('cfg-public-key').value.trim();
  const svc  = document.getElementById('cfg-service-id').value.trim();
  const tpl  = document.getElementById('cfg-template-id').value.trim();
  const gurl = document.getElementById('cfg-gas-url').value.trim();
  const gint = parseInt(document.getElementById('cfg-polling').value);
  ejsCfg = {publicKey:pub, serviceId:svc, templateId:tpl};
  gasCfg = {webAppUrl:gurl, pollingInterval:gint};
  notifTargets = [];
  document.querySelectorAll('.notif-target-row').forEach(row=>{
    const n = row.querySelector('.nt-name').value.trim();
    const e = row.querySelector('.nt-email').value.trim();
    if(n||e) notifTargets.push({name:n,email:e});
  });
  persistSettings();
  stopPolling();
  if(gurl && gint > 0) startPolling();
  updateSheetsStatus();
  showToast('✅ 設定を保存しました','success');
}

function persistSettings(){
  encryptedSave({
    ejsCfg, gasCfg, notifTargets,
    notifHistory: notifHistory.slice(0,100),
    notifiedPairs: [...notifiedPairs],
    buyers, sellers, deals
  });
}

// ============================================================
//  GOOGLE SHEETS / GAS SYNC
// ============================================================
function updateSheetsStatus(){
  const el = document.getElementById('sheets-status');
  const pi = document.getElementById('polling-indicator');
  if(!gasCfg.webAppUrl){
    el.textContent = '未設定';
    el.className = 'sheets-status';
    if(pi) pi.style.display = 'none';
    return;
  }
  if(gasCfg.pollingInterval > 0 && pollingTimer){
    if(pi) pi.style.display = 'flex';
  } else {
    if(pi) pi.style.display = 'none';
  }
}

function startPolling(){
  stopPolling();
  if(!gasCfg.webAppUrl || gasCfg.pollingInterval <= 0) return;
  const ms = gasCfg.pollingInterval * 60 * 1000;
  pollingTimer = setInterval(()=>{ syncFromGAS(true); }, ms);
  document.getElementById('polling-indicator').style.display = 'flex';
}

function stopPolling(){
  if(pollingTimer){ clearInterval(pollingTimer); pollingTimer = null; }
  const pi = document.getElementById('polling-indicator');
  if(pi) pi.style.display = 'none';
}

async function syncFromGAS(silent=false){
  const inputUrl = document.getElementById('cfg-gas-url')?.value.trim();
  if(inputUrl) gasCfg.webAppUrl = inputUrl; // 保存前でも即時反映
  const url = gasCfg.webAppUrl;
  if(!url){
    showToast('⚠️ GAS Web App URLが設定されていません\n「設定」タブで入力してください','error');
    return;
  }
  const btn = document.getElementById('sheets-sync-btn');
  const statusEl = document.getElementById('sheets-status');
  const iconEl = document.getElementById('sheets-sync-icon');
  if(btn){ btn.disabled = true; }
  if(iconEl){ iconEl.style.animation = 'spin 0.8s linear infinite'; iconEl.style.display='inline-block'; }
  if(statusEl){ statusEl.textContent = '同期中…'; statusEl.className = 'sheets-status loading'; }

  try{
    const res = await fetch(url, {method:'GET', cache:'no-cache', redirect:'follow'});
    if(!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    if(data.error) throw new Error(data.error);

    let changed = false;
    if(data.buyers && data.buyers.length){
      buyers = data.buyers;
      changed = true;
    }
    if(data.sellers && data.sellers.length){
      sellers = data.sellers;
      changed = true;
    }
    if(data.deals && data.deals.length){
      deals = data.deals;
      renderDeals();
    }

    const now = new Date().toLocaleTimeString('ja-JP',{hour:'2-digit',minute:'2-digit'});
    const bCount = data.buyers ? data.buyers.length : 0;
    const sCount = data.sellers ? data.sellers.length : 0;

    if(bCount === 0 && sCount === 0){
      statusEl.textContent = `⚠️ 同期完了 ${now}（データ0件 — シート名・列ヘッダーを確認）`;
      statusEl.className = 'sheets-status';
      if(!silent) showToast('⚠️ 同期できましたがデータが0件です\nシート名が「買主リスト」「売主リスト」になっているか、1行目に列ヘッダーがあるか確認してください','error');
    } else {
      statusEl.textContent = `✅ 同期完了 ${now}（買主${bCount}件 / 売主${sCount}件）`;
      statusEl.className = 'sheets-status ok';
      document.getElementById('upload-text').textContent = 'Sheets同期済み';
      if(!silent) showToast(`🔗 同期完了\n買主 ${bCount}件 / 売主 ${sCount}件を取得しました`,'success');
    }

    updateStats();
    renderBuyerTable();
    renderSellerTable();
    persistSettings();

    if(changed && document.getElementById('auto-match-toggle').checked){
      setTimeout(()=>{ runMatching(true); }, 300);
    }
  }catch(err){
    statusEl.textContent = '❌ 同期失敗: ' + err.message;
    statusEl.className = 'sheets-status err';
    if(!silent) showToast('❌ 同期失敗: ' + err.message,'error');
  }finally{
    if(btn){ btn.disabled = false; }
    if(iconEl){ iconEl.style.animation = ''; }
  }
}

// ============================================================
//  LINE NOTIFICATION (via GAS)
// ============================================================
async function sendLineViaGAS(message){
  const url = gasCfg.webAppUrl || document.getElementById('cfg-gas-url')?.value.trim();
  if(!url) return {success:false, error:'GAS URL未設定'};
  try{
    // Content-Type を text/plain にすることで CORS プリフライトを回避
    const res = await fetch(url, {
      method:'POST',
      body: JSON.stringify({message}),
      headers:{'Content-Type':'text/plain'},
      redirect:'follow'
    });
    if(!res.ok) return {success:false, error:'HTTP ' + res.status};
    const data = await res.json();
    return data;
  }catch(err){
    return {success:false, error:err.message};
  }
}

async function testLineNotification(){
  const statusEl = document.getElementById('line-test-status');
  if(statusEl) statusEl.textContent = '送信中…';
  const result = await sendLineViaGAS('【CHMお家マッチング】\nLINE通知テストです。\n設定が正常に完了しています ✅');
  if(result.success){
    if(statusEl) statusEl.textContent = '✅ 送信成功！';
    showToast('💬 LINEテスト通知を送信しました','line');
  }else{
    if(statusEl) statusEl.textContent = '❌ ' + (result.error||'送信失敗');
    showToast('❌ LINE送信失敗: ' + (result.error||'不明なエラー'),'error');
  }
}

async function sendHighScoreLineNotifications(){
  const threshold = parseInt(document.getElementById('score-threshold').value);
  const dedup = document.getElementById('rule-dedup')?.checked !== false;
  const highs = lastResults.filter(r=>r.score>=threshold&&(!dedup||!notifiedPairs.has(pairId(r))));
  if(!highs.length){ showToast('通知対象の新規マッチングがありません',''); return; }
  await sendLineForResults(highs);
}

async function sendLineForResults(results){
  const msg = '【CHMお家マッチング】\n高スコアマッチング ' + results.length + '件\n\n' +
    results.slice(0,5).map(r =>
      '●' + r.score + '点\n' +
      '買主: ' + (r.buyer.name||r.buyer.company) + '\n' +
      'エリア: ' + r.buyer.area + ' / ' + (r.buyer.type||'未指定') + '\n' +
      '売主: ' + r.seller.company + '\n' +
      '物件: ' + (r.seller.propName||r.seller.location) + '\n' +
      '価格: ' + r.seller.price +
      (r.seller.docUrl ? '\n📎 資料: ' + r.seller.docUrl : '')
    ).join('\n\n') + (results.length>5 ? '\n\n他'+(results.length-5)+'件…':'');
  const res = await sendLineViaGAS(msg);
  if(res.success){
    results.forEach(r=>{
      const pid = pairId(r);
      notifiedPairs.add(pid);
      notifHistory.unshift({time:new Date().toLocaleString('ja-JP'),score:r.score,
        buyer:r.buyer.company+(r.buyer.name?' '+r.buyer.name:''),
        seller:r.seller.propName||r.seller.location, status:'line', channel:'LINE'});
    });
    updateStats(); renderNotifHistory(); persistSettings();
    showToast('💬 LINEに '+results.length+'件を通知しました','line');
  }else{
    showToast('❌ LINE送信失敗: '+(res.error||'不明'),'error');
  }
}

// ============================================================
//  EXCEL UPLOAD
// ============================================================
function handleDragOver(e){ e.preventDefault(); document.getElementById('drop-zone').style.borderColor='var(--gold)'; }
function handleDrop(e){
  e.preventDefault();
  document.getElementById('drop-zone').style.borderColor='';
  const file = e.dataTransfer.files[0];
  if(file) processExcel(file);
}
function handleFileSelect(e){ if(e.target.files[0]) processExcel(e.target.files[0]); }

function processExcel(file){
  setUploadStatus('loading','⏳ 読み込み中...');
  const reader = new FileReader();
  reader.onload = function(e){
    try{
      const wb = XLSX.read(e.target.result,{type:'array'});
      let buyerCount=0, sellerCount=0;
      const buyerSheet = wb.Sheets['買主リスト'] || wb.Sheets[wb.SheetNames[0]];
      if(buyerSheet){
        const rows = XLSX.utils.sheet_to_json(buyerSheet,{header:1,defval:''});
        let hIdx = rows.findIndex(r=>String(r[1]||'').includes('氏名')||String(r[0]||'').includes('日付'));
        if(hIdx<0) hIdx=0;
        const headers = rows[hIdx].map(h=>String(h).trim());
        const col = k => headers.findIndex(h=>h.includes(k));
        const cDate=col('日付'),cName=col('氏名'),cCo=col('会社'),cTel=col('連絡'),
              cArea=col('エリア'),cBudget=col('予算'),cType=col('種別'),cSize=col('面積'),cNote=col('その他');
        const nb=[];
        for(let i=hIdx+1;i<rows.length;i++){
          const r=rows[i];
          const co=String(r[cCo]||'').trim(); const area=String(r[cArea]||'').trim();
          if(!co&&!area) continue;
          nb.push({date:formatDate(r[cDate]),name:String(r[cName]||'').trim(),company:co,
            contact:String(cTel>=0?r[cTel]:'').trim(),area,budget:String(cBudget>=0?r[cBudget]:'').trim(),
            type:String(cType>=0?r[cType]:'').trim(),size:String(cSize>=0?r[cSize]:'').trim(),
            note:String(cNote>=0?r[cNote]:'').trim()});
        }
        if(nb.length){buyers=nb;buyerCount=nb.length;}
      }
      const sellerSheet = wb.Sheets['売主リスト'] || wb.Sheets[wb.SheetNames[1]];
      if(sellerSheet){
        const rows = XLSX.utils.sheet_to_json(sellerSheet,{header:1,defval:''});
        let hIdx = rows.findIndex(r=>String(r[1]||'').includes('氏名')||String(r[0]||'').includes('日付'));
        if(hIdx<0) hIdx=0;
        const headers = rows[hIdx].map(h=>String(h).trim());
        const col = k => headers.findIndex(h=>h.includes(k));
        const cDate=col('日付'),cName=col('氏名'),cCo=col('会社'),cTel=col('連絡'),cRole=col('態様'),
              cType=col('種別'),cPropName=col('物件名'),cLoc=col('所在'),cPrice=col('価格'),
              cLand=col('土地'),cBldg=col('建物'),cBuilt=col('築年'),cNote=col('その他');
        const ns=[];
        for(let i=hIdx+1;i<rows.length;i++){
          const r=rows[i];
          const co=String(r[cCo]||'').trim(); const loc=String(cLoc>=0?r[cLoc]:'').trim();
          if(!co&&!loc) continue;
          ns.push({date:formatDate(r[cDate]),name:String(r[cName]||'').trim(),company:co,
            contact:String(cTel>=0?r[cTel]:'').trim(),role:String(cRole>=0?r[cRole]:'').trim(),
            type:String(cType>=0?r[cType]:'').trim(),propName:String(cPropName>=0?r[cPropName]:'').trim(),
            location:loc,price:String(cPrice>=0?r[cPrice]:'').trim(),land:String(cLand>=0?r[cLand]:'').trim(),
            building:String(cBldg>=0?r[cBldg]:'').trim(),built:String(cBuilt>=0?r[cBuilt]:'').trim(),
            age:'',note:String(cNote>=0?r[cNote]:'').trim()});
        }
        if(ns.length){sellers=ns;sellerCount=ns.length;}
      }
      updateStats(); renderBuyerTable(); renderSellerTable(); persistSettings();
      setUploadStatus('ok',`✅ ${file.name}（買主${buyerCount} / 売主${sellerCount}件）`);
      document.getElementById('upload-text').textContent = file.name;
      showToast(`📊 Excel読込完了\n買主 ${buyerCount}件 / 売主 ${sellerCount}件`,'success');
      if(document.getElementById('auto-match-toggle').checked) setTimeout(()=>runMatching(true),400);
    }catch(err){
      setUploadStatus('','❌ 読み込みエラー: '+err.message);
      showToast('❌ Excelの読み込みに失敗しました\n'+err.message,'error');
    }
  };
  reader.readAsArrayBuffer(file);
}

function formatDate(v){
  if(!v) return '';
  if(typeof v==='number'){
    const d=new Date(Math.round((v-25569)*86400*1000));
    return `${d.getFullYear()}/${String(d.getMonth()+1).padStart(2,'0')}/${String(d.getDate()).padStart(2,'0')}`;
  }
  return String(v);
}
function setUploadStatus(cls,msg){
  const el=document.getElementById('upload-status');
  el.className='upload-status '+cls; el.textContent=msg;
}

// ============================================================
//  NAV
// ============================================================
function showSection(name,btn){
  document.querySelectorAll('.section').forEach(s=>s.classList.remove('active'));
  document.querySelectorAll('nav button').forEach(b=>b.classList.remove('active'));
  document.getElementById('sec-'+name).classList.add('active');
  if(btn) btn.classList.add('active');
  if(name==='buyers') renderBuyerTable();
  if(name==='sellers') renderSellerTable();
  if(name==='settings') renderSettingsPage();
  // モバイルフッターナビも同期
  document.querySelectorAll('.mobile-nav button').forEach(b=>{
    b.classList.toggle('active', b.dataset.section===name);
  });
  // ナビを閉じる（スマホ）
  closeNav();
  // ページトップへ
  window.scrollTo({top:0,behavior:'smooth'});
}

// ============================================================
//  HAMBURGER MENU
// ============================================================
function toggleNav(){
  const nav = document.getElementById('main-nav');
  const ham = document.getElementById('hamburger');
  const open = nav.classList.toggle('open');
  ham.classList.toggle('open', open);
}

function closeNav(){
  const nav = document.getElementById('main-nav');
  const ham = document.getElementById('hamburger');
  nav.classList.remove('open');
  ham.classList.remove('open');
}

// 外タップでナビを閉じる
document.addEventListener('click', e=>{
  const nav = document.getElementById('main-nav');
  const ham = document.getElementById('hamburger');
  if(nav && ham && nav.classList.contains('open')){
    if(!nav.contains(e.target) && !ham.contains(e.target)) closeNav();
  }
});

// ============================================================
//  STATS
// ============================================================
function updateStats(){
  document.getElementById('stat-buyers').textContent = buyers.length;
  document.getElementById('stat-sellers').textContent = sellers.length;
  document.getElementById('stat-notified').textContent = notifHistory.length;
  const bb=document.getElementById('nav-badge-buyers');
  const sb=document.getElementById('nav-badge-sellers');
  const db=document.getElementById('nav-badge-deals');
  if(bb){bb.textContent=buyers.length;bb.className='nav-badge'+(buyers.length===0?' zero':'');}
  if(sb){sb.textContent=sellers.length;sb.className='nav-badge'+(sellers.length===0?' zero':'');}
  if(db){db.textContent=deals.length;db.className='nav-badge'+(deals.length===0?' zero':'');}
  // モバイルバッジ
  const mbb=document.getElementById('mn-badge-buyers');
  const msb=document.getElementById('mn-badge-sellers');
  const mdb=document.getElementById('mn-badge-deals');
  if(mbb){mbb.textContent=buyers.length;mbb.style.display=buyers.length?'flex':'none';}
  if(msb){msb.textContent=sellers.length;msb.style.display=sellers.length?'flex':'none';}
  if(mdb){mdb.textContent=deals.length;mdb.style.display=deals.length?'flex':'none';}
}

// ============================================================
//  TYPE BADGE
// ============================================================
function typeBadge(type){
  if(!type) return '';
  const known=['土地','一棟マンション','収益マンション','収益物件','ホテル','建物','連棟戸建','中古戸建','新築戸建'];
  const cls = known.includes(type)?'type-'+type:'type-default';
  return `<span class="td-badge ${h(cls)}">${h(type)}</span>`;
}

// ============================================================
//  TABLES
// ============================================================
function renderBuyerTable(data){
  const tbody=document.getElementById('buyer-table-body');
  const rawList=data||buyers;
  const list=getSortedData('buyer',rawList);
  document.getElementById('buyer-count').textContent=list.length+'件';
  if(!list.length){tbody.innerHTML=`<tr><td colspan="6" class="no-match">データがありません</td></tr>`;return;}
  tbody.innerHTML=list.map(b=>{
    const origIdx=buyers.indexOf(b);
    return `<tr class="clickable" onclick="openDetailModal('buyer',${origIdx})">
      <td><div class="td-name">${h(b.name)||'—'}</div><div class="td-company">${h(b.company)}</div></td>
      <td style="white-space:nowrap">${h(b.contact)||'—'}</td>
      <td class="td-area">${h(b.area)}</td>
      <td class="td-price">${h(b.budget)||'—'}</td>
      <td>${typeBadge(b.type)}</td>
      <td><div>${h(b.size)||'—'}</div><div class="td-note">${h(b.note)}</div></td>
    </tr>`;
  }).join('');
  // 買主指定セレクトを最新に
  if(currentMatchMode==='buyer') refreshBuyerSelect();
  else if(document.getElementById('buyer-select')) refreshBuyerSelect();
}

function renderSellerTable(data){
  const tbody=document.getElementById('seller-table-body');
  const rawList=data||sellers;
  const list=getSortedData('seller',rawList);
  document.getElementById('seller-count').textContent=list.length+'件';
  if(!list.length){tbody.innerHTML=`<tr><td colspan="8" class="no-match">データがありません</td></tr>`;return;}
  tbody.innerHTML=list.map(s=>{
    const origIdx=sellers.indexOf(s);
    const docHref = safeUrl(s.docUrl);
    return `<tr class="clickable" onclick="openDetailModal('seller',${origIdx})">
      <td><div class="td-name">${h(s.name)||'—'}</div><div class="td-company">${h(s.company)}</div></td>
      <td>${typeBadge(s.type)}</td>
      <td><div style="font-weight:600;font-size:13px">${h(s.propName)||'—'}</div><div class="td-area">${h(s.location)}</div></td>
      <td class="td-price">${h(s.price)}</td>
      <td class="td-area">${h(s.land)||'—'}</td>
      <td class="td-area">${h(s.building)||'—'}</td>
      <td class="td-area">${h(s.built)||(s.age?'築'+h(s.age):'—')}</td>
      <td class="td-note">${h(s.note)||''}</td>
      <td>${docHref?`<a href="${h(docHref)}" target="_blank" rel="noopener noreferrer" onclick="event.stopPropagation()" style="display:inline-flex;align-items:center;gap:4px;background:var(--info-bg);color:var(--info);border:1px solid rgba(26,74,139,0.2);padding:4px 10px;border-radius:5px;font-size:11px;font-weight:700;text-decoration:none;white-space:nowrap;">📄 資料</a>`:'—'}</td>
    </tr>`;
  }).join('');
  // 売主指定セレクトを最新に
  if(currentMatchMode==='seller') refreshSellerSelect();
  else if(document.getElementById('seller-select')) refreshSellerSelect();
}

function filterTable(mode){
  if(mode==='buyer'){
    const q=document.getElementById('buyer-search').value.toLowerCase();
    const t=document.getElementById('buyer-type-filter').value;
    renderBuyerTable(buyers.filter(b=>(!q||[b.name,b.company,b.area,b.note].join(' ').toLowerCase().includes(q))&&(!t||b.type.includes(t))));
  }else{
    const q=document.getElementById('seller-search').value.toLowerCase();
    const t=document.getElementById('seller-type-filter').value;
    renderSellerTable(sellers.filter(s=>(!q||[s.name,s.company,s.propName,s.location,s.note].join(' ').toLowerCase().includes(q))&&(!t||s.type.includes(t))));
  }
}

// ============================================================
//  MATCHING ENGINE
// ============================================================
function scoreMatch(buyer,seller){
  let score=0; const tags=[];

  // ── 物件種別（最大35点）──────────────────────────
  const bType=(buyer.type||'').toLowerCase();
  const sType=(seller.type||'').toLowerCase();
  const typeMap={
    '土地':['土地'],'一棟マンション':['一棟マンション','収益マンション'],
    '収益物件':['収益マンション','収益物件','一棟マンション'],
    '収益マンション':['収益マンション','収益物件','一棟マンション'],
    'ホテル':['ホテル','建物'],'建物':['建物','ビル','ホテル'],
    '戸建':['戸建','中古戸建','新築戸建','連棟戸建'],
    'ビル・土地':['土地','建物'],'土地・収益物件':['土地','収益物件','収益マンション'],
    '土地・建物':['土地','建物'],
  };
  let typeMatch=false;
  if(bType&&sType){
    if(bType===sType||sType.includes(bType)||bType.includes(sType)) typeMatch=true;
    for(const[bk,sv] of Object.entries(typeMap)){
      if(bType.includes(bk.toLowerCase())) for(const s of sv) if(sType.includes(s.toLowerCase())){typeMatch=true;break;}
    }
  }
  if(typeMatch){score+=35;tags.push({label:'種別一致: '+(seller.type||''),cls:'tag-type'});}

  // ── エリア（最大40点）厳格判定 ───────────────────
  const bArea=(buyer.area||'').toLowerCase();
  const sLoc=(seller.location||'').toLowerCase();
  let areaScore=0, areaLabel='';

  // 区・市・町・村・駅名レベルの単語に分割
  const areaWords=bArea.replace(/[・、。　〜～\/]/g,' ').split(/\s+/).filter(w=>w.length>=2);

  // 3文字以上の完全一致（市区町村・駅名レベル）→ 40点
  for(const w of areaWords){
    if(w.length>=3 && sLoc.includes(w)){areaScore=40;areaLabel=w;break;}
  }
  // 2文字の一致（区名など）→ 28点
  if(!areaScore){
    for(const w of areaWords){
      if(w.length===2 && sLoc.includes(w)){areaScore=28;areaLabel=w;break;}
    }
  }
  // 都道府県レベルのみ一致 → 15点
  if(!areaScore){
    const prefs=['大阪','東京','神奈川','京都','兵庫','愛知','福岡','北海道','熊本','奈良','滋賀','三重','広島','岡山','静岡','千葉','埼玉'];
    for(const p of prefs){
      if(bArea.includes(p)&&sLoc.includes(p)){areaScore=15;areaLabel=p+'エリア';break;}
    }
  }
  // 全国・日本全国 → 8点
  if(!areaScore&&(bArea.includes('全国')||bArea.includes('日本全国'))){areaScore=8;areaLabel='全国対象';}

  if(areaScore){score+=areaScore;tags.push({label:'エリア: '+areaLabel,cls:'tag-area'});}

  // ── 予算（最大15点）─────────────────────────────
  const bBudget=buyer.budget||'', sPrice=seller.price||'';
  if(bBudget&&sPrice&&bBudget!=='相場'&&bBudget!=='—'){
    const parse=str=>{const m=str.replace(/,/g,'').match(/(\d+(?:\.\d+)?)(億|万)?/);if(!m)return null;const n=parseFloat(m[1]);return m[2]==='億'?n*1e8:m[2]==='万'?n*1e4:n;};
    const bA=parse(bBudget),sA=parse(sPrice);
    if(bA&&sA){
      const r=sA/bA;
      if(r<=1.0){score+=15;tags.push({label:'予算内',cls:'tag-match'});}
      else if(r<=1.15){score+=10;tags.push({label:'予算近似',cls:'tag-partial'});}
      else if(r<=1.3){score+=5;tags.push({label:'予算やや超過',cls:'tag-partial'});}
    }
  }else if(bBudget==='相場'||!bBudget) score+=3;

  // ── 面積・条件ボーナス（最大10点）───────────────
  if(buyer.size&&seller.land){
    const ps=str=>{const m=str.replace(/,/g,'').match(/(\d+(?:\.\d+)?)/);return m?parseFloat(m[1]):null;};
    const bS=ps(buyer.size), sS=ps(seller.land);
    if(bS&&sS&&sS>=bS*0.8){score+=7;tags.push({label:'面積条件OK',cls:'tag-match'});}
  }

  return{score:Math.min(score,100),tags};
}

let lastResults=[];
let currentMatchMode='all';

function runMatching(fromUpload=false){
  const filterType=document.getElementById('filter-type').value.toLowerCase();
  const filterArea=document.getElementById('filter-area').value.toLowerCase();
  const threshold=parseInt(document.getElementById('score-threshold').value);
  const results=[];
  for(const buyer of buyers){
    if(filterType&&!(buyer.type||'').toLowerCase().includes(filterType)) continue;
    if(filterArea&&!(buyer.area||'').toLowerCase().includes(filterArea)) continue;
    for(const seller of sellers){
      const{score,tags}=scoreMatch(buyer,seller);
      if(score>=20) results.push({buyer,seller,score,tags});
    }
  }
  results.sort((a,b)=>b.score-a.score);
  lastResults=results;
  document.getElementById('stat-matches').textContent=results.length;
  const highScores=results.filter(r=>r.score>=threshold);
  const container=document.getElementById('match-results');
  if(!results.length){
    container.innerHTML=`<div class="empty-state"><div class="empty-icon">🔍</div><p>マッチング候補が見つかりませんでした</p></div>`;
    return;
  }
  container.innerHTML=results.map((r,i)=>{
    const sc=r.score>=60?'high':r.score>=35?'mid':'low';
    const isHigh=r.score>=threshold;
    const tagsHtml=r.tags.map(t=>`<span class="match-tag ${h(t.cls)}">${h(t.label)}</span>`).join('');
    const pairKey=pairId(r);
    const alreadySent=notifiedPairs.has(pairKey);
    return `<div class="match-result-card${isHigh?' high-alert':''}">
      <div class="match-header">
        <div class="party-card">
          <div class="party-role role-buyer">買主ニーズ</div>
          <div class="party-name">${h(r.buyer.name)||'（匿名）'}</div>
          <div class="party-company">${h(r.buyer.company)}</div>
          <div class="party-detail">
            <div>エリア：<span>${h(r.buyer.area)}</span></div>
            <div>種別：<span>${h(r.buyer.type)||'未指定'}</span></div>
            ${r.buyer.budget?`<div>予算：<span>${h(r.buyer.budget)}</span></div>`:''}
            ${r.buyer.size?`<div>面積：<span>${h(r.buyer.size)}</span></div>`:''}
            ${r.buyer.note?`<div style="color:var(--gray-400);font-size:11px;margin-top:2px">${h(r.buyer.note)}</div>`:''}
          </div>
        </div>
        <div class="match-score-badge">
          <div class="score-circle ${sc}">
            <span class="score-num">${r.score}</span>
            <span class="score-pct">点</span>
          </div>
          <div class="score-bar-wrap">
            <div class="score-bar-track"><div class="score-bar-fill ${sc}" style="width:${r.score}%"></div></div>
          </div>
          <div class="score-label">${sc==='high'?'高適合':sc==='mid'?'中適合':'参考'}</div>
          ${isHigh?`<div style="font-size:10px;color:var(--success);margin-top:4px;font-weight:700;">🔔 通知対象</div>`:''}
        </div>
        <div class="party-card">
          <div class="party-role role-seller">売り物件</div>
          <div class="party-name">${h(r.seller.propName||r.seller.location)}</div>
          <div class="party-company">${h(r.seller.company)}</div>
          <div class="party-detail">
            <div>所在地：<span>${h(r.seller.location)}</span></div>
            <div>種別：<span>${h(r.seller.type)}</span></div>
            <div>価格：<span>${h(r.seller.price)}</span></div>
            ${r.seller.land?`<div>土地：<span>${h(r.seller.land)}</span></div>`:''}
            ${r.seller.built||r.seller.age?`<div>築年：<span>${h(r.seller.built||'築'+r.seller.age)}</span></div>`:''}
            ${r.seller.note?`<div style="color:var(--gray-400);font-size:11px;margin-top:2px">${h(r.seller.note)}</div>`:''}
          </div>
        </div>
      </div>
      <div class="match-body">
        ${tagsHtml}
        <button class="contact-btn" onclick="showContactInfo(${i})">📞 連絡先</button>
        ${isHigh&&!alreadySent?`
          <button class="line-notify-btn" id="lbtn-${i}" onclick="sendSingleLineNotify(${i})">💬 LINE通知</button>
          <button class="notify-btn" id="nbtn-${i}" onclick="sendMatchNotification(${i})">📧 メール通知</button>
        `:''}
        ${alreadySent?`<span class="notified-badge">✅ 通知済み</span>`:''}
      </div>
    </div>`;
  }).join('');

  const ruleUpload=document.getElementById('rule-upload')?.checked;
  const ruleManual=document.getElementById('rule-manual')?.checked;
  const ruleLine=document.getElementById('rule-line')?.checked;
  if((fromUpload&&ruleUpload)||(!fromUpload&&ruleManual)){
    const newHighs=highScores.filter(r=>!notifiedPairs.has(pairId(r)));
    if(newHighs.length>0){
      autoSendNotifications(newHighs);
      if(ruleLine) sendLineForResults(newHighs);
    }
  }
}

function pairId(r){
  return [r.buyer.company,r.buyer.area,r.buyer.type,r.seller.company,r.seller.propName||r.seller.location].join('|');
}

function showContactInfo(i){
  const r=lastResults[i]; if(!r) return;
  showToast(`📋 買主: ${r.buyer.contact||r.buyer.company}\n売主: ${r.seller.contact||r.seller.company}`,'success');
}

function resetMatching(){
  document.getElementById('filter-type').value='';
  document.getElementById('filter-area').value='';
  document.getElementById('stat-matches').textContent='—';
  document.getElementById('match-results').innerHTML=`<div class="empty-state"><div class="empty-icon">🏢</div><p>「マッチング実行」ボタンを押すか<br>データを同期すると照合結果が表示されます</p></div>`;
}

// ============================================================
//  MATCH MODE TABS
// ============================================================
function switchMatchMode(mode){
  currentMatchMode = mode;
  ['all','buyer','seller'].forEach(m=>{
    document.getElementById('tab-'+m).classList.toggle('active', m===mode);
    const ctrl = document.getElementById('ctrl-'+m);
    if(ctrl) ctrl.style.display = (m===mode) ? (m==='all'?'flex':'flex') : 'none';
  });
  // 指定モードに切替時はセレクトを最新状態に更新
  if(mode==='buyer')  refreshBuyerSelect();
  if(mode==='seller') refreshSellerSelect();
  // 結果エリアをリセット
  document.getElementById('match-results').innerHTML=`<div class="empty-state"><div class="empty-icon">${mode==='buyer'?'👤':mode==='seller'?'🏢':'🏠'}</div><p>${mode==='buyer'?'買主を選んでマッチング実行してください':mode==='seller'?'物件を選んでマッチング実行してください':'マッチング実行ボタンを押してください'}</p></div>`;
  // 一括通知ボタンはall時のみ表示
  document.getElementById('match-bulk-actions').style.display = mode==='all' ? 'flex' : 'none';
}

// ── 買主指定 ──────────────────────────────────────────────────
function refreshBuyerSelect(){
  const sel = document.getElementById('buyer-select');
  const cur = sel.value;
  sel.innerHTML = '<option value="">── 買主を選んでください ──</option>' +
    buyers.map((b,i)=>`<option value="${i}">${h(b.name||b.company||'買主'+(i+1))} ${b.area?'/ '+h(b.area):''} ${b.type?'/ '+h(b.type):''}</option>`).join('');
  if(cur) sel.value = cur;
  onBuyerSelectChange();
}

function onBuyerSelectChange(){
  const idx = parseInt(document.getElementById('buyer-select').value);
  const btn = document.getElementById('buyer-match-btn');
  const preview = document.getElementById('buyer-preview');
  if(isNaN(idx) || !buyers[idx]){
    btn.disabled = true;
    preview.style.display = 'none';
    return;
  }
  btn.disabled = false;
  const b = buyers[idx];
  preview.style.display = 'block';
  document.getElementById('buyer-preview-body').innerHTML = [
    b.name    ? `<div class="pin-preview-item">氏名：<span>${h(b.name)}</span></div>` : '',
    b.company ? `<div class="pin-preview-item">会社：<span>${h(b.company)}</span></div>` : '',
    b.area    ? `<div class="pin-preview-item">希望エリア：<span>${h(b.area)}</span></div>` : '',
    b.type    ? `<div class="pin-preview-item">種別：<span>${h(b.type)}</span></div>` : '',
    b.budget  ? `<div class="pin-preview-item">予算：<span>${h(b.budget)}</span></div>` : '',
    b.size    ? `<div class="pin-preview-item">希望面積：<span>${h(b.size)}</span></div>` : '',
    b.note    ? `<div class="pin-preview-item" style="grid-column:1/-1">備考：<span>${h(b.note)}</span></div>` : '',
  ].join('');
}

// ── 売主指定 ──────────────────────────────────────────────────
function refreshSellerSelect(){
  const sel = document.getElementById('seller-select');
  const cur = sel.value;
  sel.innerHTML = '<option value="">── 物件を選んでください ──</option>' +
    sellers.map((s,i)=>`<option value="${i}">${h(s.propName||s.location||'物件'+(i+1))} ${s.company?'/ '+h(s.company):''} ${s.type?'/ '+h(s.type):''}</option>`).join('');
  if(cur) sel.value = cur;
  onSellerSelectChange();
}

function onSellerSelectChange(){
  const idx = parseInt(document.getElementById('seller-select').value);
  const btn = document.getElementById('seller-match-btn');
  const preview = document.getElementById('seller-preview');
  if(isNaN(idx) || !sellers[idx]){
    btn.disabled = true;
    preview.style.display = 'none';
    return;
  }
  btn.disabled = false;
  const s = sellers[idx];
  preview.style.display = 'block';
  document.getElementById('seller-preview-body').innerHTML = [
    s.propName  ? `<div class="pin-preview-item">物件名：<span>${h(s.propName)}</span></div>` : '',
    s.company   ? `<div class="pin-preview-item">会社：<span>${h(s.company)}</span></div>` : '',
    s.location  ? `<div class="pin-preview-item">所在地：<span>${h(s.location)}</span></div>` : '',
    s.type      ? `<div class="pin-preview-item">種別：<span>${h(s.type)}</span></div>` : '',
    s.price     ? `<div class="pin-preview-item">価格：<span>${h(s.price)}</span></div>` : '',
    s.land      ? `<div class="pin-preview-item">土地面積：<span>${h(s.land)}</span></div>` : '',
    s.built     ? `<div class="pin-preview-item">築年：<span>${h(s.built)}</span></div>` : '',
    s.note      ? `<div class="pin-preview-item" style="grid-column:1/-1">備考：<span>${h(s.note)}</span></div>` : '',
  ].join('');
}

// ── 指定マッチング実行（買主/売主共通） ──────────────────────
function runPinnedMatch(){
  const container = document.getElementById('match-results');
  let results = [];

  if(currentMatchMode === 'buyer'){
    const idx = parseInt(document.getElementById('buyer-select').value);
    if(isNaN(idx) || !buyers[idx]){ showToast('買主を選択してください','error'); return; }
    const buyer = buyers[idx];
    const typeFilter = document.getElementById('bm-type').value.toLowerCase();
    const areaFilter = document.getElementById('bm-area').value.toLowerCase();
    const threshold  = parseInt(document.getElementById('bm-threshold').value);
    let pool = sellers.filter(s=>
      (!typeFilter || (s.type||'').toLowerCase().includes(typeFilter)) &&
      (!areaFilter || (s.location||'').toLowerCase().includes(areaFilter))
    );
    for(const seller of pool){
      const{score,tags} = scoreMatch(buyer,seller);
      if(score >= threshold) results.push({buyer, seller, score, tags});
    }
    results.sort((a,b)=>b.score-a.score);
    renderPinnedResults(results, 'buyer', buyer);

  } else {
    const idx = parseInt(document.getElementById('seller-select').value);
    if(isNaN(idx) || !sellers[idx]){ showToast('物件を選択してください','error'); return; }
    const seller = sellers[idx];
    const typeFilter = document.getElementById('sm-type').value.toLowerCase();
    const areaFilter = document.getElementById('sm-area').value.toLowerCase();
    const threshold  = parseInt(document.getElementById('sm-threshold').value);
    let pool = buyers.filter(b=>
      (!typeFilter || (b.type||'').toLowerCase().includes(typeFilter)) &&
      (!areaFilter || (b.area||'').toLowerCase().includes(areaFilter))
    );
    for(const buyer of pool){
      const{score,tags} = scoreMatch(buyer,seller);
      if(score >= threshold) results.push({buyer, seller, score, tags});
    }
    results.sort((a,b)=>b.score-a.score);
    renderPinnedResults(results, 'seller', seller);
  }
}

function renderPinnedResults(results, mode, pinned){
  const container = document.getElementById('match-results');
  if(!results.length){
    container.innerHTML=`<div class="empty-state"><div class="empty-icon">🔍</div><p>条件に合う候補が見つかりませんでした<br>フィルターやスコア閾値を緩めてみてください</p></div>`;
    return;
  }

  const isBuyerMode = (mode === 'buyer');
  const colLabel = isBuyerMode ? '売り物件' : '買主ニーズ';

  const rows = results.map((r,i) => {
    const sc = r.score>=60?'high':r.score>=35?'mid':'low';
    const tagsHtml = r.tags.map(t=>`<span class="match-tag ${h(t.cls)}">${h(t.label)}</span>`).join('');
    const other = isBuyerMode ? r.seller : r.buyer;
    const name  = isBuyerMode
      ? h(r.seller.propName||r.seller.location||'—')
      : h(r.buyer.name||r.buyer.company||'—');
    const company = isBuyerMode ? h(r.seller.company) : h(r.buyer.company);
    const detail1 = isBuyerMode
      ? `所在地: ${h(r.seller.location)} / ${h(r.seller.type)}`
      : `エリア: ${h(r.buyer.area)} / ${h(r.buyer.type||'未指定')}`;
    const detail2 = isBuyerMode
      ? `価格: ${h(r.seller.price||'—')}`
      : `予算: ${h(r.buyer.budget||'—')}`;
    const contact = isBuyerMode ? h(r.seller.contact||'—') : h(r.buyer.contact||'—');
    const alreadySent = notifiedPairs.has(pairId(r));
    return `<tr data-idx="${i}">
      <td class="pin-check"><input type="checkbox" class="pin-row-check" data-idx="${i}" onclick="event.stopPropagation()"></td>
      <td class="pin-score-cell"><span class="pin-score-pill ${sc}">${r.score}点</span></td>
      <td><div style="font-weight:700;color:var(--navy)">${name}</div><div style="font-size:11px;color:var(--gray-600)">${company}</div></td>
      <td style="font-size:12px;color:var(--gray-600)">${detail1}<br>${detail2}</td>
      <td style="font-size:12px;">${contact}</td>
      <td><div class="pin-tags">${tagsHtml}</div></td>
      <td style="white-space:nowrap;">
        ${alreadySent
          ? `<span class="notified-badge">✅ 通知済み</span>`
          : `<button class="line-notify-btn" onclick="event.stopPropagation();pinnedSendLine(${i})">💬 LINE</button>
             <button class="notify-btn" onclick="event.stopPropagation();pinnedSendMail(${i})">📧 メール</button>`
        }
      </td>
    </tr>`;
  }).join('');

  container.innerHTML = `
    <div class="pin-result-wrap">
      <table class="pin-result-table">
        <thead><tr>
          <th class="pin-check"><input type="checkbox" id="pin-check-all" onclick="toggleAllPinChecks(this)" title="全選択"></th>
          <th>スコア</th>
          <th>${colLabel}</th>
          <th>詳細</th>
          <th>連絡先</th>
          <th>マッチ要因</th>
          <th>通知</th>
        </tr></thead>
        <tbody>${rows}</tbody>
      </table>
      <div class="pin-result-actions">
        <button class="pin-select-all-btn" onclick="toggleAllPinChecks(document.getElementById('pin-check-all'),true)">全選択</button>
        <span style="font-size:12px;color:var(--gray-600);margin-left:0.5rem;">チェックした候補をまとめて通知：</span>
        <button class="match-btn line-btn" style="font-size:12px;padding:6px 14px;" onclick="pinnedBulkLine()">💬 LINE一括</button>
        <button class="match-btn" style="font-size:12px;padding:6px 14px;" onclick="pinnedBulkMail()">📧 メール一括</button>
        <span style="margin-left:auto;font-size:12px;color:var(--gray-600);">${results.length}件該当</span>
      </div>
    </div>`;

  // 行クリックで詳細表示
  lastResults = results;
}

function toggleAllPinChecks(master, forceOn=false){
  const checks = document.querySelectorAll('.pin-row-check');
  const val = forceOn ? true : master.checked;
  checks.forEach(c=>{ c.checked=val; });
  document.getElementById('pin-check-all').checked = val;
}

function getCheckedPinnedResults(){
  return [...document.querySelectorAll('.pin-row-check:checked')]
    .map(c => lastResults[parseInt(c.dataset.idx)])
    .filter(Boolean);
}

function pinnedSendLine(idx){
  const r = lastResults[idx]; if(!r) return;
  sendLineForResults([r]);
}
function pinnedSendMail(idx){
  const r = lastResults[idx]; if(!r) return;
  doSendNotification([r]);
}
function pinnedBulkLine(){
  const checked = getCheckedPinnedResults();
  if(!checked.length){ showToast('通知する候補にチェックを入れてください','error'); return; }
  sendLineForResults(checked);
}
function pinnedBulkMail(){
  const checked = getCheckedPinnedResults();
  if(!checked.length){ showToast('通知する候補にチェックを入れてください','error'); return; }
  doSendNotification(checked);
}

async function sendSingleLineNotify(idx){
  const r=lastResults[idx]; if(!r) return;
  const btn=document.getElementById('lbtn-'+idx);
  if(btn){btn.textContent='送信中…';btn.disabled=true;}
  await sendLineForResults([r]);
  setTimeout(()=>runMatching(false),300);
}

// ============================================================
//  EMAIL NOTIFICATION
// ============================================================
function getEmailConfig(){
  const pub=document.getElementById('cfg-public-key')?.value.trim()||ejsCfg.publicKey;
  const svc=document.getElementById('cfg-service-id')?.value.trim()||ejsCfg.serviceId;
  const tpl=document.getElementById('cfg-template-id')?.value.trim()||ejsCfg.templateId;
  return{publicKey:pub,serviceId:svc,templateId:tpl};
}

function getNotifTargets(){
  const rows=document.querySelectorAll('.notif-target-row');
  if(rows.length){
    return Array.from(rows).map(row=>({name:row.querySelector('.nt-name').value.trim(),email:row.querySelector('.nt-email').value.trim()})).filter(t=>t.email);
  }
  return notifTargets.filter(t=>t.email);
}

async function sendMatchNotification(idx){
  const r=lastResults[idx]; if(!r) return;
  const btn=document.getElementById('nbtn-'+idx);
  if(btn){btn.textContent='送信中…';btn.disabled=true;}
  await doSendNotification([r]);
  setTimeout(()=>runMatching(false),300);
}

async function sendHighScoreNotifications(){
  const threshold=parseInt(document.getElementById('score-threshold').value);
  const dedup=document.getElementById('rule-dedup')?.checked!==false;
  const highs=lastResults.filter(r=>r.score>=threshold&&(!dedup||!notifiedPairs.has(pairId(r))));
  if(!highs.length){showToast('通知対象の新規マッチングがありません','');return;}
  await doSendNotification(highs);
}

async function autoSendNotifications(results){
  if(!results.length) return;
  await doSendNotification(results);
}

async function doSendNotification(results){
  const cfg=getEmailConfig();
  const targets=getNotifTargets();
  if(!cfg.publicKey||!cfg.serviceId||!cfg.templateId){
    showToast('⚠️ EmailJSの設定が未完了です','error'); return;
  }
  if(!targets.length){
    showToast('⚠️ 通知先メールが設定されていません','error'); return;
  }
  emailjs.init(cfg.publicKey);
  const matchText=results.map(r=>`\n【スコア ${r.score}点】\n▸ 買主: ${r.buyer.name||'—'} / ${r.buyer.company} / ${r.buyer.contact||'—'}\n  希望エリア: ${r.buyer.area} | 種別: ${r.buyer.type||'未指定'} | 予算: ${r.buyer.budget||'—'}\n▸ 売物件: ${r.seller.propName||r.seller.location} / ${r.seller.company} / ${r.seller.contact||'—'}\n  所在地: ${r.seller.location} | 種別: ${r.seller.type} | 価格: ${r.seller.price}`).join('\n---\n');
  const now=new Date().toLocaleString('ja-JP');
  let sentCount=0;
  for(const target of targets){
    try{
      await emailjs.send(cfg.serviceId,cfg.templateId,{
        to_name:target.name, to_email:target.email,
        match_count:results.length, match_details:matchText,
        sent_at:now, from_name:'CHMお家マッチング 物件情報交換所'
      });
      sentCount++;
    }catch(err){ console.error('EmailJS error:',err); }
  }
  results.forEach(r=>{
    notifiedPairs.add(pairId(r));
    notifHistory.unshift({time:now,score:r.score,buyer:r.buyer.company+(r.buyer.name?' '+r.buyer.name:''),seller:r.seller.propName||r.seller.location,status:sentCount>0?'sent':'error',channel:'メール'});
  });
  updateStats(); renderNotifHistory(); persistSettings();
  if(sentCount>0){
    showToast(`📧 ${results.length}件を ${sentCount}名に通知しました`,'success');
  }else{
    showToast(`❌ メール送信失敗\nEmailJSの設定を確認してください`,'error');
  }
}

function renderNotifHistory(){
  const el=document.getElementById('notif-history'); if(!el) return;
  document.getElementById('history-count').textContent=notifHistory.length+'件';
  if(!notifHistory.length){el.innerHTML='<div class="no-match">通知履歴はありません</div>';return;}
  el.innerHTML=notifHistory.slice(0,50).map(hn=>`
    <div class="notif-item">
      <div class="notif-dot ${hn.status==='line'?'line':h(hn.status)}"></div>
      <div style="flex:1">
        <div style="font-weight:700;color:var(--navy)">${h(hn.buyer)} → ${h(hn.seller)}</div>
        <div style="font-size:11px;color:var(--gray-600)">スコア ${h(String(hn.score))}点 / ${h(hn.channel||'')} ${hn.status==='sent'||hn.status==='line'?'✅ 送信済み':'❌ 送信失敗'}</div>
      </div>
      <div class="notif-time">${h(hn.time)}</div>
    </div>`).join('');
}

async function testEmail(){
  const cfg=getEmailConfig();
  const targets=getNotifTargets();
  if(!cfg.publicKey){showToast('⚠️ Public Keyを入力してください','error');return;}
  if(!targets.length){showToast('⚠️ テスト送信先のメールを入力してください','error');return;}
  emailjs.init(cfg.publicKey);
  const now=new Date().toLocaleString('ja-JP');
  try{
    await emailjs.send(cfg.serviceId,cfg.templateId,{
      to_name:targets[0].name, to_email:targets[0].email,
      match_count:1, match_details:'これはテスト通知です。\nEmailJSの設定が正常に完了しています。',
      sent_at:now, from_name:'CHMお家マッチング 物件情報交換所'
    });
    showToast('✅ テストメールを送信しました','success');
  }catch(err){
    showToast('❌ テスト送信失敗: '+err.text,'error');
  }
}

// ============================================================
//  SETTINGS PAGE
// ============================================================
function renderSettingsPage(){
  document.getElementById('cfg-public-key').value=ejsCfg.publicKey||'';
  document.getElementById('cfg-service-id').value=ejsCfg.serviceId||'';
  document.getElementById('cfg-template-id').value=ejsCfg.templateId||'';
  document.getElementById('cfg-gas-url').value=gasCfg.webAppUrl||'';
  const polSel=document.getElementById('cfg-polling');
  if(polSel) polSel.value=String(gasCfg.pollingInterval||5);
  initNotifTargets();
  renderNotifHistory();
}

function initNotifTargets(){
  const container=document.getElementById('notif-targets'); if(!container) return;
  if(!notifTargets.length) notifTargets=[{name:'担当者A',email:''}];
  container.innerHTML=notifTargets.map((t,i)=>`
    <div class="notif-target-row" style="display:grid;grid-template-columns:1fr 2fr auto;gap:8px;margin-bottom:8px;align-items:center;">
      <input class="nt-name" type="text" value="${h(t.name)}" placeholder="担当者名" style="border:1px solid rgba(184,150,62,0.3);border-radius:6px;padding:7px 10px;font-family:'Noto Sans JP',sans-serif;font-size:12px;outline:none;">
      <input class="nt-email" type="email" value="${h(t.email)}" placeholder="メールアドレス" style="border:1px solid rgba(184,150,62,0.3);border-radius:6px;padding:7px 10px;font-family:'Noto Sans JP',sans-serif;font-size:12px;outline:none;">
      <button onclick="removeNotifTarget(this)" style="background:var(--danger-bg);color:var(--danger);border:none;padding:7px 10px;border-radius:6px;cursor:pointer;font-size:12px;">✕</button>
    </div>`).join('');
}

function addNotifTarget(){ notifTargets.push({name:'',email:''}); initNotifTargets(); }
function removeNotifTarget(btn){
  const rows=document.querySelectorAll('.notif-target-row');
  if(rows.length<=1){showToast('担当者は1件以上必要です','');return;}
  btn.closest('.notif-target-row').remove();
}

function toggleGuide(){
  const el=document.getElementById('gas-guide-content');
  el.classList.toggle('open');
}

function copyGasCode(){
  const code=document.getElementById('gas-code-block').textContent;
  navigator.clipboard.writeText(code).then(()=>{
    showToast('✅ GASコードをクリップボードにコピーしました','success');
  }).catch(()=>{
    showToast('コピーできませんでした。手動でコピーしてください','error');
  });
}

// ============================================================
//  MODAL
// ============================================================
let currentModalMode='buyer';
function openAddModal(mode){
  currentModalMode=mode;
  document.getElementById('modal-title').textContent=mode==='buyer'?'買いニーズ登録':'売り物件登録';
  document.getElementById('f-area-label').textContent=mode==='buyer'?'希望エリア':'物件所在地';
  document.getElementById('f-budget-label').textContent=mode==='buyer'?'予算':'売出価格';
  document.getElementById('f-size-label').textContent=mode==='buyer'?'希望面積':'土地面積';
  document.getElementById('f-role-wrap').style.display=mode==='seller'?'block':'none';
  document.getElementById('f-land-wrap').style.display=mode==='seller'?'block':'none';
  document.getElementById('f-docurl-wrap').style.display=mode==='seller'?'block':'none';
  ['f-name','f-company','f-contact','f-area','f-budget','f-type','f-size','f-note','f-land','f-role','f-docurl'].forEach(id=>{const el=document.getElementById(id);if(el)el.value='';});
  document.getElementById('add-modal').classList.remove('hidden');
}
function closeModal(){ document.getElementById('add-modal').classList.add('hidden'); }

function saveEntry(){
  const name=document.getElementById('f-name').value;
  const company=document.getElementById('f-company').value;
  const contact=document.getElementById('f-contact').value;
  const area=document.getElementById('f-area').value;
  const budget=document.getElementById('f-budget').value;
  const type=document.getElementById('f-type').value;
  const size=document.getElementById('f-size').value;
  const note=document.getElementById('f-note').value;
  if(!company&&!name){showFieldError('f-name','氏名または会社名を入力してください');return;}
  if(!area){showFieldError('f-area','エリアを入力してください');return;}
  const today=new Date().toLocaleDateString('ja-JP',{year:'numeric',month:'2-digit',day:'2-digit'}).replace(/\//g,'/');
  if(currentModalMode==='buyer'){
    const entry={date:today,name,company,contact,area,budget,type,size,note};
    buyers.push(entry);
    showToast('✅ 買いニーズを登録しました','success');
    updateStats(); persistSettings();
    // Sheetsにも書き込み
    writeToSheets('addBuyer', entry);
    if(document.getElementById('rule-register')?.checked) checkNewEntryMatch('buyer',buyers[buyers.length-1]);
  }else{
    const role=document.getElementById('f-role').value;
    const land=document.getElementById('f-land').value;
    const docUrl=document.getElementById('f-docurl').value.trim();
    const entry={date:today,name,company,contact,role,type,propName:'',location:area,price:budget,land,building:'',built:'',age:'',note,docUrl};
    sellers.push(entry);
    showToast('✅ 売り物件を登録しました','success');
    updateStats(); persistSettings();
    // Sheetsにも書き込み
    writeToSheets('addSeller', entry);
    if(document.getElementById('rule-register')?.checked) checkNewEntryMatch('seller',sellers[sellers.length-1]);
  }
  closeModal();
}

// GASへの書き込みリクエスト（失敗しても画面には影響しない）
async function writeToSheets(action, data){
  const url = gasCfg.webAppUrl || document.getElementById('cfg-gas-url')?.value.trim();
  if(!url) return;
  try{
    await fetch(url, {
      method:'POST',
      body: JSON.stringify({action, data}),
      headers:{'Content-Type':'text/plain'},
      redirect:'follow'
    });
  }catch(e){ console.warn('Sheets書き込み失敗:', e); }
}

async function checkNewEntryMatch(mode,entry){
  const threshold=parseInt(document.getElementById('score-threshold').value);
  const newHighs=[];
  if(mode==='buyer'){
    for(const seller of sellers){
      const{score,tags}=scoreMatch(entry,seller);
      if(score>=threshold&&!notifiedPairs.has(pairId({buyer:entry,seller}))) newHighs.push({buyer:entry,seller,score,tags});
    }
  }else{
    for(const buyer of buyers){
      const{score,tags}=scoreMatch(buyer,entry);
      if(score>=threshold&&!notifiedPairs.has(pairId({buyer,seller:entry}))) newHighs.push({buyer,seller:entry,score,tags});
    }
  }
  if(newHighs.length){
    await doSendNotification(newHighs);
    if(document.getElementById('rule-line')?.checked) await sendLineForResults(newHighs);
  }
}

// ============================================================
//  DEAL MODAL
// ============================================================
function openDealModal(){ document.getElementById('deal-modal').classList.remove('hidden'); }
function closeDealModal(){ document.getElementById('deal-modal').classList.add('hidden'); }
function saveDeal(){
  const buyer=document.getElementById('d-buyer').value;
  const seller=document.getElementById('d-seller').value;
  if(!buyer&&!seller){alert('買主または売主を入力してください');return;}
  const deal={buyer,seller,name:document.getElementById('d-name').value,location:document.getElementById('d-location').value,price:document.getElementById('d-price').value,date:new Date().toLocaleDateString('ja-JP')};
  deals.push(deal);
  closeDealModal();
  showToast('🤝 成約を記録しました','success');
  renderDeals(); persistSettings();
  // Sheetsにも書き込み
  writeToSheets('addDeal', deal);
}
function renderDeals(){
  const el=document.getElementById('deals-body');
  if(!deals.length){el.innerHTML='<div class="empty-state"><div class="empty-icon">🤝</div><p>成約データはまだありません</p></div>';return;}
  el.innerHTML=`<table class="data-table"><thead><tr><th>日付</th><th>買主/仲介</th><th>売主/仲介</th><th>物件名</th><th>所在地</th><th>成約価格</th></tr></thead><tbody>${deals.map(d=>`<tr><td>${h(d.date)}</td><td>${h(d.buyer)}</td><td>${h(d.seller)}</td><td>${h(d.name)||'—'}</td><td>${h(d.location)||'—'}</td><td class="td-price">${h(d.price)||'—'}</td></tr>`).join('')}</tbody></table>`;
}

// ============================================================
//  TOAST
// ============================================================
function showToast(msg,type=''){
  const t=document.getElementById('toast');
  t.textContent=msg; t.className='toast show '+(type||'');
  clearTimeout(t._timer);
  t._timer=setTimeout(()=>{t.className='toast';},4000);
}

// ============================================================
//  TABLE SORT
// ============================================================

function sortTable(mode,col){
  const st=sortState[mode];
  st.dir=(st.col===col)?-st.dir:1;
  st.col=col;
  // Reset all arrows for this mode
  document.querySelectorAll(`[id^="${mode==='buyer'?'ba':'sa'}-"]`).forEach(el=>{el.textContent='⇅';el.className='sort-arrow';});
  const arrowEl=document.getElementById((mode==='buyer'?'ba':'sa')+'-'+col);
  if(arrowEl){arrowEl.textContent=st.dir===1?'▲':'▼';arrowEl.className='sort-arrow active';}
  filterTable(mode);
}

function getSortedData(mode,data){
  const st=sortState[mode];
  if(!st.col) return data;
  return [...data].sort((a,b)=>{
    const av=a[st.col]||'', bv=b[st.col]||'';
    const an=parseFloat(String(av).replace(/[^0-9.]/g,'')),bn=parseFloat(String(bv).replace(/[^0-9.]/g,''));
    if(!isNaN(an)&&!isNaN(bn)) return (an-bn)*st.dir;
    return String(av).localeCompare(String(bv),'ja')*st.dir;
  });
}

// ============================================================
//  EXCEL EXPORT
// ============================================================
function exportToExcel(mode){
  const data=mode==='buyer'?buyers:sellers;
  if(!data.length){showToast('エクスポートするデータがありません','');return;}
  let rows;
  if(mode==='buyer'){
    rows=[['登録日','氏名','会社名','連絡先','希望エリア','予算','物件種別','希望面積','備考']];
    data.forEach(b=>rows.push([b.date,b.name,b.company,b.contact,b.area,b.budget,b.type,b.size,b.note]));
  }else{
    rows=[['登録日','氏名','会社名','連絡先','取引態様','物件種別','物件名','所在地','価格','土地面積','建物面積','築年','備考']];
    data.forEach(s=>rows.push([s.date,s.name,s.company,s.contact,s.role,s.type,s.propName,s.location,s.price,s.land,s.building,s.built,s.note]));
  }
  const ws=XLSX.utils.aoa_to_sheet(rows);
  const wb=XLSX.utils.book_new();
  XLSX.utils.book_append_sheet(wb,ws,mode==='buyer'?'買主リスト':'売主リスト');
  const fname=`CHM_${mode==='buyer'?'買主リスト':'売主リスト'}_${new Date().toLocaleDateString('ja-JP').replace(/\//g,'')}.xlsx`;
  XLSX.writeFile(wb,fname);
  showToast(`📊 ${mode==='buyer'?'買主リスト':'売主リスト'}をエクスポートしました`,'success');
}

// ============================================================
//  SETTINGS EXPORT / IMPORT
// ============================================================
function exportSettings(){
  const data=JSON.stringify({ejsCfg,gasCfg,notifTargets,buyers,sellers,deals,
    notifHistory:notifHistory.slice(0,100),notifiedPairs:[...notifiedPairs]},null,2);
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([data],{type:'application/json'}));
  a.download=`CHM_バックアップ_${new Date().toLocaleDateString('ja-JP').replace(/\//g,'')}.json`;
  a.click(); URL.revokeObjectURL(a.href);
  showToast('💾 データをエクスポートしました','success');
}

function importSettings(){
  const input=document.createElement('input');
  input.type='file'; input.accept='.json';
  input.onchange=e=>{
    const file=e.target.files[0]; if(!file) return;
    const reader=new FileReader();
    reader.onload=ev=>{
      try{
        const p=JSON.parse(ev.target.result);
        if(!confirm(`データをインポートします。現在のデータは上書きされます。\n買主: ${(p.buyers||[]).length}件 / 売主: ${(p.sellers||[]).length}件\n\nよろしいですか？`)) return;
        if(p.ejsCfg) Object.assign(ejsCfg,p.ejsCfg);
        if(p.gasCfg) Object.assign(gasCfg,p.gasCfg);
        if(p.notifTargets) notifTargets=p.notifTargets;
        if(p.notifHistory) notifHistory=p.notifHistory;
        if(p.notifiedPairs) notifiedPairs=new Set(p.notifiedPairs);
        if(p.buyers) buyers=p.buyers;
        if(p.sellers) sellers=p.sellers;
        if(p.deals) deals=p.deals;
        persistSettings(); updateStats(); renderBuyerTable(); renderSellerTable(); renderSettingsPage();
        showToast('✅ データをインポートしました','success');
      }catch(err){ showToast('❌ インポート失敗: '+err.message,'error'); }
    };
    reader.readAsText(file);
  };
  input.click();
}

// ============================================================
//  DETAIL MODAL
// ============================================================
let detailMode='buyer', detailIdx=-1;

function openDetailModal(mode,idx){
  detailMode=mode; detailIdx=idx;
  const entry=mode==='buyer'?buyers[idx]:sellers[idx];
  if(!entry) return;
  document.getElementById('detail-modal-title').textContent=mode==='buyer'?'買主ニーズ詳細':'売り物件詳細';
  const body=document.getElementById('detail-modal-body');
  if(mode==='buyer'){
    body.innerHTML=`
      <div class="detail-section">
        <h4>登録者情報</h4>
        <div class="detail-grid">
          <div><div class="detail-label">氏名</div><div class="detail-val">${h(entry.name)||'—'}</div></div>
          <div><div class="detail-label">会社名</div><div class="detail-val">${h(entry.company)||'—'}</div></div>
          <div><div class="detail-label">連絡先</div><div class="detail-val">${h(entry.contact)||'—'}</div></div>
          <div><div class="detail-label">登録日</div><div class="detail-val">${h(entry.date)||'—'}</div></div>
        </div>
      </div>
      <div class="detail-section">
        <h4>希望条件</h4>
        <div class="detail-grid">
          <div><div class="detail-label">希望エリア</div><div class="detail-val">${h(entry.area)||'—'}</div></div>
          <div><div class="detail-label">物件種別</div><div class="detail-val">${h(entry.type)||'—'}</div></div>
          <div><div class="detail-label">予算</div><div class="detail-val">${h(entry.budget)||'—'}</div></div>
          <div><div class="detail-label">希望面積</div><div class="detail-val">${h(entry.size)||'—'}</div></div>
        </div>
        ${entry.note?`<div style="margin-top:0.7rem"><div class="detail-label">備考</div><div class="detail-val">${h(entry.note)}</div></div>`:''}
      </div>`;
  }else{
    const docHref = safeUrl(entry.docUrl);
    body.innerHTML=`
      <div class="detail-section">
        <h4>登録者情報</h4>
        <div class="detail-grid">
          <div><div class="detail-label">氏名</div><div class="detail-val">${h(entry.name)||'—'}</div></div>
          <div><div class="detail-label">会社名</div><div class="detail-val">${h(entry.company)||'—'}</div></div>
          <div><div class="detail-label">連絡先</div><div class="detail-val">${h(entry.contact)||'—'}</div></div>
          <div><div class="detail-label">取引態様</div><div class="detail-val">${h(entry.role)||'—'}</div></div>
        </div>
      </div>
      <div class="detail-section">
        <h4>物件情報</h4>
        <div class="detail-grid">
          <div><div class="detail-label">物件名</div><div class="detail-val">${h(entry.propName)||'—'}</div></div>
          <div><div class="detail-label">所在地</div><div class="detail-val">${h(entry.location)||'—'}</div></div>
          <div><div class="detail-label">物件種別</div><div class="detail-val">${h(entry.type)||'—'}</div></div>
          <div><div class="detail-label">売出価格</div><div class="detail-val">${h(entry.price)||'—'}</div></div>
          <div><div class="detail-label">土地面積</div><div class="detail-val">${h(entry.land)||'—'}</div></div>
          <div><div class="detail-label">建物面積</div><div class="detail-val">${h(entry.building)||'—'}</div></div>
          <div><div class="detail-label">築年</div><div class="detail-val">${h(entry.built)||(entry.age?'築'+h(entry.age):'—')}</div></div>
          <div><div class="detail-label">登録日</div><div class="detail-val">${h(entry.date)||'—'}</div></div>
        </div>
        ${entry.note?`<div style="margin-top:0.7rem"><div class="detail-label">備考</div><div class="detail-val">${h(entry.note)}</div></div>`:''}
        ${docHref?`<div style="margin-top:1rem"><a href="${h(docHref)}" target="_blank" rel="noopener noreferrer" style="display:inline-flex;align-items:center;gap:8px;background:var(--info-bg);color:var(--info);border:1px solid rgba(26,74,139,0.25);padding:10px 18px;border-radius:8px;font-size:13px;font-weight:700;text-decoration:none;">📄 詳細資料（PDF）を開く</a></div>`:''}
      </div>`;
  }
  document.getElementById('detail-modal').classList.remove('hidden');
}

function closeDetailModal(){
  document.getElementById('detail-modal').classList.add('hidden');
}

function editFromDetail(){
  const entry=detailMode==='buyer'?buyers[detailIdx]:sellers[detailIdx];
  if(!entry) return;
  closeDetailModal();
  openAddModal(detailMode);
  setTimeout(()=>{
    document.getElementById('f-name').value=entry.name||'';
    document.getElementById('f-company').value=entry.company||'';
    document.getElementById('f-contact').value=entry.contact||'';
    document.getElementById('f-area').value=detailMode==='buyer'?(entry.area||''):(entry.location||'');
    document.getElementById('f-budget').value=detailMode==='buyer'?(entry.budget||''):(entry.price||'');
    document.getElementById('f-type').value=entry.type||'';
    document.getElementById('f-size').value=detailMode==='buyer'?(entry.size||''):(entry.land||'');
    document.getElementById('f-note').value=entry.note||'';
    if(detailMode==='seller'){
      document.getElementById('f-role').value=entry.role||'';
      document.getElementById('f-land').value=entry.land||'';
      document.getElementById('f-docurl').value=entry.docUrl||'';
    }
    document.getElementById('modal-title').textContent=detailMode==='buyer'?'買いニーズ編集':'売り物件編集';
    const saveBtn=document.querySelector('#add-modal .modal-actions .match-btn:not(.secondary)');
    if(saveBtn){saveBtn.textContent='変更を保存';saveBtn.onclick=updateEntry;}
  },30);
}

function updateEntry(){
  const name=document.getElementById('f-name').value.trim();
  const company=document.getElementById('f-company').value.trim();
  const area=document.getElementById('f-area').value.trim();
  const budget=document.getElementById('f-budget').value.trim();
  const type=document.getElementById('f-type').value;
  const size=document.getElementById('f-size').value.trim();
  const note=document.getElementById('f-note').value.trim();
  const contact=document.getElementById('f-contact').value.trim();
  if(!company&&!name){showFieldError('f-name','氏名または会社名を入力してください');return;}
  if(!area){showFieldError('f-area','エリアを入力してください');return;}
  if(detailMode==='buyer'){
    Object.assign(buyers[detailIdx],{name,company,contact,area,budget,type,size,note});
    renderBuyerTable();
  }else{
    const role=document.getElementById('f-role').value;
    const land=document.getElementById('f-land').value.trim();
    const docUrl=document.getElementById('f-docurl').value.trim();
    Object.assign(sellers[detailIdx],{name,company,contact,role,type,location:area,price:budget,land,note,docUrl});
    renderSellerTable();
  }
  persistSettings();
  showToast('✅ 変更を保存しました','success');
  const saveBtn=document.querySelector('#add-modal .modal-actions .match-btn:not(.secondary)');
  if(saveBtn){saveBtn.textContent='登録する';saveBtn.onclick=saveEntry;}
  closeModal();
}

function deleteFromDetail(){
  const entry=detailMode==='buyer'?buyers[detailIdx]:sellers[detailIdx];
  if(!entry) return;
  const label=entry.name||entry.company||entry.propName||'この項目';
  if(!confirm(`「${label}」を削除します。\nこの操作は元に戻せません。よろしいですか？`)) return;
  if(detailMode==='buyer') buyers.splice(detailIdx,1);
  else sellers.splice(detailIdx,1);
  persistSettings(); updateStats(); closeDetailModal();
  if(detailMode==='buyer') renderBuyerTable();
  else renderSellerTable();
  showToast(`🗑 削除しました`,'success');
}

// ============================================================
//  FORM VALIDATION HELPER
// ============================================================
function showFieldError(fieldId,msg){
  const el=document.getElementById(fieldId);
  if(el){
    el.classList.add('invalid');
    el.focus();
    el.addEventListener('input',()=>el.classList.remove('invalid'),{once:true});
  }
  showToast('⚠️ '+msg,'error');
}

// GASコードをpre要素へ安全に注入（HTML特殊文字の破損を防ぐ）
(function injectGasCode(){
  const el = document.getElementById('gas-code-block');
  if(!el) return;
  el.textContent = [
"// =====================================================",
"//  CHMお家マッチング — GAS連携スクリプト",
"//  対応シート: 買主リスト / 売主リスト / 成約リスト",
"//",
"//  【スクリプトプロパティに設定する値（任意）】",
"//    LINE_CHANNEL_ACCESS_TOKEN : LINEチャンネルアクセストークン",
"//    LINE_RECIPIENT_ID         : 送信先グループID",
"//    SCORE_THRESHOLD           : 通知スコア閾値（例: 60）",
"// =====================================================",
"",
"function doGet(e) {",
"  try {",
"    const ss          = SpreadsheetApp.getActiveSpreadsheet();",
"    const buyerSheet  = ss.getSheetByName('買主リスト');",
"    const sellerSheet = ss.getSheetByName('売主リスト');",
"    const dealSheet   = ss.getSheetByName('成約リスト');",
"    const buyers      = buyerSheet  ? parseBuyerSheet(buyerSheet)   : [];",
"    const sellers     = sellerSheet ? parseSellerSheet(sellerSheet) : [];",
"    const deals       = dealSheet   ? parseDealSheet(dealSheet)     : [];",
"    return jsonOut({ buyers, sellers, deals,",
"      updated: Utilities.formatDate(new Date(), 'Asia/Tokyo', 'yyyy/MM/dd HH:mm:ss'),",
"      counts: { buyers: buyers.length, sellers: sellers.length, deals: deals.length } });",
"  } catch(err) { return jsonOut({ error: err.message }); }",
"}",
"",
"function doPost(e) {",
"  try {",
"    const body = JSON.parse(e.postData.contents);",
"    if (body.events) { captureRecipientId(body.events); return jsonOut({ ok: true }); }",
"    if (body.message) return jsonOut(pushLineMessage(body.message));",
"    // スプレッドシートへの書き込みリクエスト",
"    if (body.action === 'addBuyer')  return jsonOut(appendBuyer(body.data));",
"    if (body.action === 'addSeller') return jsonOut(appendSeller(body.data));",
"    if (body.action === 'addDeal')   return jsonOut(appendDeal(body.data));",
"    return jsonOut({ error: '不明なリクエスト' });",
"  } catch(err) { return jsonOut({ success: false, error: err.message }); }",
"}",
"",
"// ── 買主リスト パース ──────────────────────────────────────",
"// 列: 日付 / 氏名 / 会社名 / 連絡先 / 希望エリア / エリア詳細 / 予算 / 物件種別 / 希望面積/坪数 / その他 / 連絡入れ確認済 / 備考",
"function parseBuyerSheet(sheet) {",
"  const rows = sheet.getDataRange().getValues();",
"  if (rows.length < 2) return [];",
"  const fmt = v => !v && v !== 0 ? '' : v instanceof Date",
"    ? Utilities.formatDate(v, 'Asia/Tokyo', 'yyyy/MM/dd') : String(v).trim();",
"  const headers = rows[0].map(h => String(h).trim());",
"  const col = (...keys) => { for(const k of keys){ const i=headers.findIndex(h=>h.includes(k)); if(i>=0) return i; } return -1; };",
"  const cD=col('日付'), cN=col('氏名'), cC=col('会社名','会社'),",
"        cT=col('連絡先','連絡'), cA=col('希望エリア','エリア'),",
"        cAd=col('エリア詳細'), cB=col('予算'),",
"        cTy=col('物件種別','種別'), cS=col('希望面積','面積','坪'),",
"        cOt=col('その他'), cCk=col('連絡入れ'), cNo=col('備考');",
"  const res = [];",
"  for (let i = 1; i < rows.length; i++) {",
"    const r = rows[i];",
"    const nm=fmt(r[cN]), co=fmt(r[cC<0?2:cC]), ar=fmt(r[cA<0?4:cA]);",
"    if (!nm && !co && !ar) continue;",
"    res.push({",
"      date:    fmt(r[cD<0?0:cD]),",
"      name:    nm,",
"      company: co,",
"      contact: fmt(r[cT<0?3:cT]),",
"      area:    ar,",
"      areaDetail: fmt(r[cAd<0?5:cAd]),",
"      budget:  fmt(r[cB<0?6:cB]),",
"      type:    fmt(r[cTy<0?7:cTy]),",
"      size:    fmt(r[cS<0?8:cS]),",
"      other:   fmt(r[cOt<0?9:cOt]),",
"      checked: fmt(r[cCk<0?10:cCk]),",
"      note:    fmt(r[cNo<0?11:cNo]),",
"    });",
"  }",
"  return res;",
"}",
"",
"// ── 売主リスト パース ──────────────────────────────────────",
"// 列: 日付 / 氏名 / 会社名 / 連絡先 / 取引態様 / 物件種別 / 物件名 / 所在地 / 価格 / 土地面積 / 建物面積 / 築年数 / その他 / 詳細資料PDF",
"function parseSellerSheet(sheet) {",
"  const rows = sheet.getDataRange().getValues();",
"  if (rows.length < 2) return [];",
"  const fmt = v => !v && v !== 0 ? '' : v instanceof Date",
"    ? Utilities.formatDate(v, 'Asia/Tokyo', 'yyyy/MM/dd') : String(v).trim();",
"  const headers = rows[0].map(h => String(h).trim());",
"  const col = (...keys) => { for(const k of keys){ const i=headers.findIndex(h=>h.includes(k)); if(i>=0) return i; } return -1; };",
"  const cD=col('日付'), cN=col('氏名'), cC=col('会社名','会社'),",
"        cT=col('連絡先','連絡'), cR=col('取引態様','態様'),",
"        cTy=col('物件種別','種別'), cP=col('物件名'),",
"        cL=col('所在地','所在'), cPr=col('価格'),",
"        cLa=col('土地面積','土地'), cBl=col('建物面積','建物'),",
"        cBu=col('築年数','築年','築'), cOt=col('その他'),",
"        cUrl=col('詳細資料','資料','PDF','URL','リンク');",
"  const res = [];",
"  for (let i = 1; i < rows.length; i++) {",
"    const r = rows[i];",
"    const co=fmt(r[cC<0?2:cC]), lo=fmt(r[cL<0?7:cL]), nm=fmt(r[cN<0?1:cN]);",
"    if (!co && !lo && !nm) continue;",
"    res.push({",
"      date:     fmt(r[cD<0?0:cD]),",
"      name:     nm,",
"      company:  co,",
"      contact:  fmt(r[cT<0?3:cT]),",
"      role:     fmt(r[cR<0?4:cR]),",
"      type:     fmt(r[cTy<0?5:cTy]),",
"      propName: fmt(r[cP<0?6:cP]),",
"      location: lo,",
"      price:    fmt(r[cPr<0?8:cPr]),",
"      land:     fmt(r[cLa<0?9:cLa]),",
"      building: fmt(r[cBl<0?10:cBl]),",
"      built:    fmt(r[cBu<0?11:cBu]),",
"      note:     fmt(r[cOt<0?12:cOt]),",
"      docUrl:   fmt(r[cUrl<0?13:cUrl]),",
"    });",
"  }",
"  return res;",
"}",
"",
"// ── 成約リスト パース ──────────────────────────────────────",
"function parseDealSheet(sheet) {",
"  const rows = sheet.getDataRange().getValues();",
"  if (rows.length < 2) return [];",
"  const fmt = v => !v && v !== 0 ? '' : v instanceof Date",
"    ? Utilities.formatDate(v, 'Asia/Tokyo', 'yyyy/MM/dd') : String(v).trim();",
"  const res = [];",
"  for (let i = 1; i < rows.length; i++) {",
"    const r = rows[i];",
"    if (!r[0] && !r[1] && !r[2]) continue;",
"    res.push({ date:fmt(r[0]), buyer:fmt(r[1]), seller:fmt(r[2]),",
"               name:fmt(r[3]), location:fmt(r[4]), price:fmt(r[5]) });",
"  }",
"  return res;",
"}",
"",
"// ── スプレッドシートへの追記 ───────────────────────────────",
"function appendBuyer(data) {",
"  const ss = SpreadsheetApp.getActiveSpreadsheet();",
"  const sheet = ss.getSheetByName('買主リスト');",
"  if (!sheet) return { success: false, error: '買主リストシートが見つかりません' };",
"  const today = Utilities.formatDate(new Date(), 'Asia/Tokyo', 'yyyy/MM/dd');",
"  sheet.appendRow([today, data.name||'', data.company||'', data.contact||'',",
"    data.area||'', data.areaDetail||'', data.budget||'', data.type||'',",
"    data.size||'', data.note||'', '', '']);",
"  return { success: true };",
"}",
"",
"function appendSeller(data) {",
"  const ss = SpreadsheetApp.getActiveSpreadsheet();",
"  const sheet = ss.getSheetByName('売主リスト');",
"  if (!sheet) return { success: false, error: '売主リストシートが見つかりません' };",
"  const today = Utilities.formatDate(new Date(), 'Asia/Tokyo', 'yyyy/MM/dd');",
"  sheet.appendRow([today, data.name||'', data.company||'', data.contact||'',",
"    data.role||'', data.type||'', data.propName||'', data.location||'',",
"    data.price||'', data.land||'', data.building||'', data.built||'',",
"    data.note||'', data.docUrl||'']);",
"  return { success: true };",
"}",
"",
"function appendDeal(data) {",
"  const ss = SpreadsheetApp.getActiveSpreadsheet();",
"  const sheet = ss.getSheetByName('成約リスト');",
"  if (!sheet) return { success: false, error: '成約リストシートが見つかりません' };",
"  const today = Utilities.formatDate(new Date(), 'Asia/Tokyo', 'yyyy/MM/dd');",
"  sheet.appendRow([today, data.buyer||'', data.seller||'',",
"    data.name||'', data.location||'', data.price||'']);",
"  return { success: true };",
"}",
"",
"// ── LINE通知 ──────────────────────────────────────────────",
"function pushLineMessage(text) {",
"  const props = PropertiesService.getScriptProperties();",
"  const token = props.getProperty('LINE_CHANNEL_ACCESS_TOKEN');",
"  const toId  = props.getProperty('LINE_RECIPIENT_ID');",
"  if (!token) return { success: false, error: 'LINE_CHANNEL_ACCESS_TOKEN未設定' };",
"  if (!toId)  return { success: false, error: 'LINE_RECIPIENT_ID未設定' };",
"  const res = UrlFetchApp.fetch('https://api.line.me/v2/bot/message/push', {",
"    method: 'post', contentType: 'application/json',",
"    headers: { Authorization: 'Bearer ' + token },",
"    payload: JSON.stringify({ to: toId, messages: [{ type: 'text', text: text }] }),",
"    muteHttpExceptions: true",
"  });",
"  const status = res.getResponseCode();",
"  return status === 200 ? { success: true } : { success: false, lineStatus: status };",
"}",
"",
"function captureRecipientId(events) {",
"  const props = PropertiesService.getScriptProperties();",
"  if (props.getProperty('LINE_RECIPIENT_ID')) return;",
"  for (const ev of events) {",
"    const id = ev.source && (ev.source.groupId || ev.source.roomId || ev.source.userId);",
"    if (id) { props.setProperty('LINE_RECIPIENT_ID', id); break; }",
"  }",
"}",
"",
"function jsonOut(obj) {",
"  return ContentService.createTextOutput(JSON.stringify(obj))",
"    .setMimeType(ContentService.MimeType.JSON);",
"}"
  ].join('\n');
})();


// CSS for spin animation
const style=document.createElement('style');
style.textContent='@keyframes spin{from{transform:rotate(0deg);}to{transform:rotate(360deg);}}.upload-status.loading{color:var(--gold-light);}';
document.head.appendChild(style);
