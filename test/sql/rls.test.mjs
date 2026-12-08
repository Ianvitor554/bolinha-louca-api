import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const migration = process.argv[2] ?? fileURLToPath(new URL('./migration.sql', import.meta.url));
const pgliteModule = process.argv[3] ?? process.env.BOLINHA_QA_PGLITE;
const { PGlite } = await import(pgliteModule ? pathToFileURL(resolve(pgliteModule)) : '@electric-sql/pglite');
const pg = new PGlite();
const userA = 'aa000000-0000-4000-8000-000000000001';
const userB = 'bb000000-0000-4000-8000-000000000002';
const installA = '3'.repeat(64);
const installB = '4'.repeat(64);
const receiptA = '5'.repeat(64);
const refundedBeforeCredit = '6'.repeat(64);
const legacyA = '7'.repeat(32);
const legacyB = 'a'.repeat(32);
const stageA = '8'.repeat(32);
const adA = '9'.repeat(32);
const ownedTables = [
  'profiles',
  'player_wallets',
  'crystal_transactions',
  'owned_skins',
  'player_progress',
  'player_records',
  'purchase_receipts',
  'sync_history',
];
const rpcNames = [
  'bl_set_display_name',
  'bl_bind_legacy_account', 'bl_link_installation', 'bl_award_crystals', 'bl_credit_google_purchase',
  'bl_mark_google_consumed', 'bl_refund_google_purchase', 'bl_grant_skin', 'bl_buy_skin',
  'bl_save_progress', 'bl_import_legacy_progress', 'bl_record_best',
];
const roles = ['postgres', 'anon', 'authenticated', 'service_role'];
let checks = 0;

function check(condition, label) {
  assert(condition, label);
  checks++;
  console.log('OK ' + label);
}

async function row(sql, params = []) {
  return (await pg.query(sql, params)).rows[0] ?? {};
}

async function scalar(sql, params = []) {
  return Object.values(await row(sql, params))[0];
}

async function asRole(role, uid = '') {
  assert(roles.includes(role));
  await pg.exec('RESET ROLE');
  await pg.exec('SET ROLE '+role);
  await pg.query(
    'select set_config(\'request.jwt.claim.sub\', $1, false), set_config(\'request.jwt.claim.role\', $2, false)',
    [uid, role],
  );
}

async function denied(sql, params = []) {
  try {
    await pg.query(sql, params);
    return false;
  } catch (error) {
    assert.equal(error.code, '42501', error.message);
    return true;
  }
}

async function rpc(name, args = []) {
  assert(rpcNames.includes(name));
  const placeholders = args.map((_item, index) => '$'+(index+1)).join(',');
  return row(`select public.${name}(${placeholders}) as response`, args);
}

async function attempt(name, args) {
  try {
    return { response: await rpc(name, args) };
  } catch (error) {
    if (error.code?.startsWith('XX') || !error.code) throw error;
    return { code: error.code, message: error.message };
  }
}

async function wallet(uid) {
  const balances = await row(`select earned_crystals,purchased_crystals,purchase_debt,billing_revision,billing_total
    from public.player_wallets where user_id=$1`, [uid]);
  assert(Object.hasOwn(balances, 'billing_revision'), 'Carteira ausente.');
  return Object.fromEntries(Object.entries(balances).map(([key, value]) => [key, Number(value)]));
}

async function ownedRows(table, uid) {
  assert(ownedTables.includes(table));
  return scalar(`select count(*)::int from public.${table} where ${table === 'profiles' ? 'id' : 'user_id'}=$1`, [uid]);
}

try {
  await pg.exec(`
    create role anon nologin;
    create role authenticated nologin;
    create role service_role nologin bypassrls;
    create schema auth;
    grant usage on schema auth to anon, authenticated, service_role;
    create table auth.users (
      id uuid primary key, email text, raw_user_meta_data jsonb default '{}'::jsonb,
      raw_app_meta_data jsonb default '{}'::jsonb, created_at timestamptz default now()
    );
    create function auth.uid() returns uuid language sql stable
      as $$ select coalesce(
        nullif(current_setting('request.jwt.claim.sub', true), ''),
        nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub'
      )::uuid $$;
    create function auth.role() returns text language sql stable
      as $$ select current_user::text $$;
    grant execute on function auth.uid(), auth.role() to anon, authenticated, service_role;
    alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
    alter default privileges in schema public grant execute on functions to anon, authenticated, service_role;
  `);

  const metadata = {display_name:'Jogador A',name:'Jogador A',role:'service_role'};
  const createUser = (uid, email) => pg.query(
    'insert into auth.users (id,email,raw_user_meta_data) values ($1,$2,$3::jsonb)',
    [uid, email, JSON.stringify(metadata)],
  );
  await createUser(userA, 'jogador-a@example.invalid');

  console.log(await scalar('select version()'));
  await pg.exec(await readFile(migration, 'utf8'));
  check(await ownedRows('profiles',userA) === 1, 'migração cria perfil para auth.users já existente');
  await createUser(userB, 'jogador-b@example.invalid');
  check(await ownedRows('profiles',userB) === 1, 'novo cadastro cria perfil automaticamente');
  check((await wallet(userA)).purchased_crystals === 0 && (await wallet(userB)).earned_crystals === 0,
    'origens de saldo começam zeradas');

  for (const name of ownedTables) {
    check(await scalar('select relrowsecurity from pg_class where oid=$1::regclass', ['public.'+name]), name+' tem RLS');
    for (const operation of ['INSERT','UPDATE','DELETE','TRUNCATE']) {
      check(!await scalar("select has_table_privilege('authenticated',$1,$2) or has_table_privilege('anon',$1,$2)",
        ['public.'+name,operation]), operation+' direto vedado para clientes em '+name);
    }
    check(!await scalar("select has_any_column_privilege('authenticated',$1,'UPDATE') or has_any_column_privilege('anon',$1,'UPDATE')",
      ['public.'+name]), 'sem concessão de UPDATE por coluna em '+name);
  }

  for (const name of rpcNames) {
    const access = await row(`select count(*)::int as found,
      bool_or(has_function_privilege('authenticated',p.oid,'EXECUTE')) or
        bool_or(has_function_privilege('anon',p.oid,'EXECUTE')) as untrusted,
      bool_and(has_function_privilege('service_role',p.oid,'EXECUTE')) as backend
      from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' and p.proname=$1`,[name]);
    check(access.found > 0 && !access.untrusted && access.backend, name+' só executável pelo backend de confiança');
  }

  await asRole('anon');
  for (const name of ownedTables) {
    const readable = !(await denied(`select ${name === 'profiles' ? 'id' : 'user_id'} from public.${name}`));
    check(!readable || await ownedRows(name,userA) === 0, 'anon não lê '+name);
  }

  await asRole('authenticated',userA);
  const noWalletWrite = await denied('update public.player_wallets set purchased_crystals=1000000 where user_id=$1',[userA]);
  check(noWalletWrite, 'cliente autenticado não altera saldo de compras');
  check(await denied('select public.bl_award_crystals($1,$2,$3,$4)',[userA,'stage',stageA,1000000]),
    'cliente autenticado não consegue forjar evento por RPC');
  await asRole('authenticated');
  check(await ownedRows('profiles',userA) === 0, 'requisição sem UID válido não vê perfil');

  await asRole('service_role');
  await rpc('bl_bind_legacy_account',[userA,legacyA]);
  await attempt('bl_bind_legacy_account',[userA,legacyA]);
  const stolenLegacy = await attempt('bl_bind_legacy_account',[userB,legacyA]);
  check(stolenLegacy.code === '23505' || stolenLegacy.response?.response === false, 'vínculo legado não pode ser tomado por outra conta');
  await rpc('bl_link_installation',[userA,installA]);
  await rpc('bl_link_installation',[userB,installB]);
  const stolenInstall = await rpc('bl_link_installation',[userB,installA]);
  check(stolenInstall.response === false, 'instalação permanece ligada à primeira conta autorizada');

  const firstReward = await rpc('bl_award_crystals',[userA,'stage',stageA,40]);
  const repeatedReward = await rpc('bl_award_crystals',[userA,'stage',stageA,40]);
  const changedReward = await rpc('bl_award_crystals',[userA,'stage',stageA,50]);
  check(firstReward.response === 'credited' && repeatedReward.response === 'already_credited' &&
    changedReward.response === 'conflict', 'retry de recompensa ou alteração de valor usa respostas explícitas');
  let balances = await wallet(userA);
  check(balances.earned_crystals === 40 && balances.purchased_crystals === 0,
    'recompensa idempotente aparece apenas no saldo conquistado');
  const malformedAd = await attempt('bl_award_crystals',[userA,'admob',adA,1000]);
  await rpc('bl_award_crystals',[userA,'admob',adA,10]);
  await rpc('bl_award_crystals',[userA,'admob',adA,10]);
  const copiedAd = await rpc('bl_award_crystals',[userB,'admob',adA,10]);
  check(malformedAd.code === '22023' && copiedAd.response === 'conflict' &&
    (await wallet(userB)).earned_crystals === 0, 'valor do AdMob é fixo e identificador do anúncio é único entre contas');
  check((await wallet(userA)).earned_crystals === 50, 'anúncio confirmado credita 10 apenas uma vez');

  await attempt('bl_credit_google_purchase',[userB,installA,'coins_500',receiptA]);
  check((await wallet(userB)).purchased_crystals === 0, 'pedido de compra com instalação de outra conta é recusado');
  await rpc('bl_credit_google_purchase',[userA,installA,'coins_500',receiptA]);
  await attempt('bl_credit_google_purchase',[userA,installA,'coins_500',receiptA]);
  await attempt('bl_credit_google_purchase',[userB,installB,'coins_500',receiptA]);
  balances = await wallet(userA);
  check(balances.purchased_crystals === 500 && balances.billing_total === 500 &&
    balances.earned_crystals === 50 && await ownedRows('purchase_receipts',userA) === 1 &&
    await ownedRows('purchase_receipts',userB) === 0, 'token Google globalmente único credita o SKU uma vez');
  const creditedRevision = balances.billing_revision;
  await rpc('bl_mark_google_consumed',[receiptA]);
  check(await scalar('select state from public.purchase_receipts where user_id=$1',[userA]) === 'consumed',
    'recibo confirmado pode ser marcado como consumido');
  check((await wallet(userA)).billing_revision === creditedRevision, 'consumo não cria crédito adicional');
  await rpc('bl_buy_skin',[userA,'red']);
  const afterPurchase = await wallet(userA);
  check(afterPurchase.earned_crystals + afterPurchase.purchased_crystals === 400,
    'compra usa o preço atual da skin comum e conserva as duas origens do saldo');
  const countSkins = await ownedRows('owned_skins',userA);
  await attempt('bl_buy_skin',[userA,'red']);
  const afterRetry = await wallet(userA);
  check(afterRetry.earned_crystals === afterPurchase.earned_crystals &&
    afterRetry.purchased_crystals === afterPurchase.purchased_crystals &&
    await ownedRows('owned_skins',userA) === countSkins, 'retry da compra de skin não debita novamente');

  await rpc('bl_refund_google_purchase',[receiptA]);
  await attempt('bl_refund_google_purchase',[receiptA]);
  const afterRefund = await wallet(userA);
  check(afterRefund.purchased_crystals === 0 && afterRefund.billing_total === 0 &&
    afterRefund.billing_revision === creditedRevision+1 &&
    afterRefund.purchase_debt > 0 &&
    await scalar('select state from public.purchase_receipts where user_id=$1',[userA]) === 'refunded',
    'reembolso após gasto reverte crédito uma vez e registra dívida');
  await rpc('bl_refund_google_purchase',[refundedBeforeCredit]);
  await attempt('bl_credit_google_purchase',[userA,installA,'coins_500',refundedBeforeCredit]);
  check((await wallet(userA)).purchased_crystals === 0 &&
    (await wallet(userA)).billing_revision === afterRefund.billing_revision,
    'cancelamento antes da confirmação impede crédito atrasado');

  const ownedAfterPurchases = await ownedRows('owned_skins',userA);
  await rpc('bl_grant_skin',[userA,'mint','progression']);
  await attempt('bl_grant_skin',[userA,'mint','progression']);
  await attempt('bl_grant_skin',[userA,'gift_extra_01','reward']);
  check(await ownedRows('owned_skins',userA) === ownedAfterPurchases+1,
    'desbloqueio de skin do catálogo é único e coleção protegida não entra na nuvem');

  const save = '{ "profile":{"version":10}, "campaign":{"stars":{"1":3}}, "progress":{"best_score":3210}, "settings":{"language":"pt_BR"} }';
  const stale = '{"profile":{"version":10},"progress":{"best_score":2}}';
  const invalid = '{"profile":{"version":10},"ad_rewards":{"account":"token-de-instalacao"}}';
  const saved = await rpc('bl_save_progress',[userA,0,save]);
  const rejectedStale = await rpc('bl_save_progress',[userA,0,stale]);
  const rejectedInvalid = await attempt('bl_save_progress',[userA,1,invalid]);
  const retrySave = await rpc('bl_save_progress',[userA,1,save]);
  check(saved.response.version === 1 && rejectedStale.response.version === 1 &&
    rejectedStale.response.error === 'save_conflict' && rejectedInvalid.code === '22023' &&
    retrySave.response.version === 1, 'CAS retorna revisão existente e identifica conflito, retry e conteúdo inválido');
  check(await ownedRows('sync_history',userA) === 1, 'retry ou atualização vencida não duplicam histórico');
  const stored = await row('select version,save from public.player_progress where user_id=$1',[userA]);
  check(Number(stored.version) === 1 && stored.save === save,
    'CAS preserva snapshot bruto e recusa versão velha e credencial de instalação');
  check(await ownedRows('sync_history',userA) > 0, 'gravação bem-sucedida fica registrada no histórico');
  await rpc('bl_bind_legacy_account',[userB,legacyB]);
  await rpc('bl_import_legacy_progress',[userB,legacyB,7,save]);
  await attempt('bl_import_legacy_progress',[userB,legacyB,7,stale]);
  await attempt('bl_import_legacy_progress',[userA,legacyB,8,stale]);
  const imported = await row('select version,save from public.player_progress where user_id=$1',[userB]);
  check(Number(imported.version) === 7 && imported.save === save &&
    await scalar('select save from public.player_progress where user_id=$1',[userA]) === save,
    'importação vinculada preserva versão e bytes sem sobrescrever progresso existente');

  await rpc('bl_record_best',[userA,6500,4100]);
  await rpc('bl_record_best',[userA,6200,4350]);
  const records = await row('select best_score,progression_score from public.player_records where user_id=$1',[userA]);
  check(Number(records.best_score) === 6500 && Number(records.progression_score) === 4350,
    'recorde e pontuação-base são monotônicos e independentes');

  await asRole('authenticated',userA);
  for (const [relation, column] of [['profiles','legacy_account_id'],['purchase_receipts','token_sha256'],
    ['crystal_transactions','event_ref']]) {
    check(await denied(`select ${column} from public.${relation}`), column+' não faz parte da leitura do cliente');
  }
  check(await denied('select * from bolinha_private.installation_links'), 'identidade da instalação fica no esquema privado');
  for (const name of ownedTables) {
    check(await ownedRows(name,userB) === 0, 'jogador A não vê linhas de B em '+name);
  }
  check(await ownedRows('purchase_receipts',userA) === 1 && await ownedRows('owned_skins',userA) === countSkins+1,
    'jogador A recupera os próprios recibos e skins');
  await asRole('authenticated',userB);
  for (const name of ownedTables) {
    check(await ownedRows(name,userA) === 0, 'jogador B não vê linhas de A em '+name);
  }

  await asRole('postgres');
  await pg.query('delete from auth.users where id=$1',[userA]);
  for (const name of ownedTables) {
    check(await ownedRows(name,userA) === 0, 'exclusão da conta remove vinculação em '+name);
  }
  const residualReceipt = await row('select user_id,state from public.purchase_receipts where token_sha256=$1',[receiptA]);
  check(residualReceipt.user_id === null && residualReceipt.state === 'refunded',
    'histórico mínimo do token sem dono continua bloqueando replay após exclusão');
  await asRole('service_role');
  const revivedPurchase = await rpc('bl_credit_google_purchase',[userB,installB,'coins_500',receiptA]);
  check(revivedPurchase.response === 'refunded' && (await wallet(userB)).purchased_crystals === 0,
    'recibo de conta excluída não pode creditar outra carteira');
  console.log(`Resultado: ${checks} verificações aprovadas em PostgreSQL local. Supabase remoto permaneceu intocado.`);
} finally {
  await asRole('postgres');
  await pg.close();
}
