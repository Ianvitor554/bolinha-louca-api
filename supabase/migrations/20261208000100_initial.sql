-- BOLINHA LOUCA. Initial Supabase migration for the trusted Node adapter.
-- Run as a project administrator, once. Existing table schemas require review.
begin;

create schema bolinha_private;
revoke all on schema bolinha_private from public, anon, authenticated, service_role;

create table public.profiles (
    id uuid primary key references auth.users(id) on delete cascade,
    display_name text not null default 'Jogador'
        check (display_name = btrim(display_name) and char_length(display_name) between 1 and 32
               and display_name !~ '[[:cntrl:]]'),
    legacy_account_id text unique check (legacy_account_id ~ '^[0-9a-f]{32}$'),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create table public.player_wallets (
    user_id uuid primary key references public.profiles(id) on delete cascade,
    earned_crystals bigint not null default 0 check (earned_crystals between 0 and 1000000000),
    purchased_crystals bigint not null default 0 check (purchased_crystals between 0 and 1000000000),
    purchase_debt bigint not null default 0 check (purchase_debt between 0 and 1000000000),
    billing_revision bigint not null default 0 check (billing_revision between 0 and 9007199254740991),
    billing_total bigint not null default 0 check (billing_total between 0 and 1000000000),
    updated_at timestamptz not null default now()
);

create table public.purchase_receipts (
    token_sha256 text primary key check (token_sha256 ~ '^[0-9a-f]{64}$'),
    -- Tombstones remain after profile deletion to preserve global replay protection.
    user_id uuid references public.profiles(id) on delete set null,
    product_id text,
    crystals bigint,
    state text not null check (state in ('verified', 'consumed', 'refunded')),
    verified_at timestamptz,
    consumed_at timestamptz,
    refunded_at timestamptz,
    check (
        (product_id is null and user_id is null and crystals is null and verified_at is null
            and consumed_at is null and state = 'refunded')
        or (
            verified_at is not null and product_id is not null and crystals is not null
            and crystals = case product_id
                when 'coins_500' then 500 when 'coins_1500' then 1500
                when 'coins_3500' then 3500 when 'coins_7500' then 7500 else -1 end
            and crystals > 0
        )
    ),
    check ((state = 'refunded') = (refunded_at is not null)),
    check (state <> 'consumed' or consumed_at is not null),
    check (state <> 'verified' or consumed_at is null)
);
create index bl_purchase_receipts_user_time
    on public.purchase_receipts (user_id, verified_at desc) where user_id is not null;

create table public.crystal_transactions (
    id bigint generated always as identity primary key,
    user_id uuid not null references public.profiles(id) on delete cascade,
    event_kind text not null check (event_kind in ('reward', 'play_purchase', 'play_refund', 'skin_purchase')),
    event_ref text not null check (char_length(event_ref) between 1 and 200),
    earned_delta bigint not null,
    purchased_delta bigint not null,
    debt_delta bigint not null,
    created_at timestamptz not null default now(),
    unique (user_id, event_kind, event_ref),
    check (
        (event_kind = 'reward' and earned_delta > 0 and purchased_delta = 0 and debt_delta = 0)
        or (event_kind = 'play_purchase' and earned_delta = 0 and purchased_delta >= 0 and debt_delta <= 0
            and purchased_delta - debt_delta > 0)
        or (event_kind = 'play_refund' and earned_delta <= 0 and purchased_delta <= 0 and debt_delta >= 0
            and -earned_delta - purchased_delta + debt_delta > 0)
        or (event_kind = 'skin_purchase' and earned_delta <= 0 and purchased_delta <= 0 and debt_delta = 0
            and earned_delta + purchased_delta < 0)
    )
);
create index bl_crystal_transactions_user_feed on public.crystal_transactions (user_id, id desc);

create table public.owned_skins (
    user_id uuid not null references public.profiles(id) on delete cascade,
    skin_id text not null check (skin_id in (
        'blue', 'red', 'green', 'yellow', 'fire', 'ice', 'lightning', 'earth', 'ninja', 'robot',
        'pirate', 'clown', 'galaxy', 'galactic_bonus', 'rainbow', 'gold', 'ghost', 'diamond',
        'neon', 'king', 'legendary', 'lola', 'mint', 'berry', 'sunny'
    )),
    source text not null check (source in ('default', 'progression', 'legacy', 'reward', 'purchase')),
    acquired_at timestamptz not null default now(),
    primary key (user_id, skin_id)
);

create table public.player_progress (
    user_id uuid primary key references public.profiles(id) on delete cascade,
    version bigint not null default 0 check (version between 0 and 9007199254740991),
    save text not null default '' check (octet_length(save) <= 262144),
    updated_at timestamptz not null default now(),
    check ((version = 0 and save = '') or (version > 0 and save <> ''))
);

create table public.player_records (
    user_id uuid primary key references public.profiles(id) on delete cascade,
    best_score bigint not null default 0 check (best_score between 0 and 9007199254740991),
    progression_score bigint not null default 0 check (progression_score between 0 and best_score),
    updated_at timestamptz not null default now()
);

create table public.sync_history (
    user_id uuid not null references public.profiles(id) on delete cascade,
    version bigint not null check (version between 1 and 9007199254740991),
    previous_version bigint not null check (previous_version >= 0 and previous_version < version),
    save_sha256 bytea not null check (octet_length(save_sha256) = 32),
    origin text not null check (origin in ('sync', 'legacy')),
    created_at timestamptz not null default now(),
    primary key (user_id, version)
);

create table bolinha_private.installation_links (
    installation_sha256 text primary key check (installation_sha256 ~ '^[0-9a-f]{64}$'),
    user_id uuid references public.profiles(id) on delete set null,
    created_at timestamptz not null default now()
);
create index bl_installations_user on bolinha_private.installation_links (user_id)
    where user_id is not null;

create table bolinha_private.reward_claims (
    event_digest bytea primary key check (octet_length(event_digest) = 32),
    user_id uuid references public.profiles(id) on delete set null,
    amount bigint not null check (amount between 1 and 1000000000),
    created_at timestamptz not null default now()
);
create index bl_reward_claims_user on bolinha_private.reward_claims (user_id) where user_id is not null;

revoke all on all tables in schema bolinha_private from public, anon, authenticated, service_role;
alter table bolinha_private.installation_links enable row level security;
alter table bolinha_private.reward_claims enable row level security;

do $rls$
declare
    relation text;
    owner_column text;
begin
    foreach relation in array array[
        'profiles', 'player_wallets', 'crystal_transactions', 'owned_skins',
        'player_progress', 'player_records', 'purchase_receipts', 'sync_history'
    ]
    loop
        owner_column := case when relation = 'profiles' then 'id' else 'user_id' end;
        execute format('revoke all on table public.%I from public, anon, authenticated, service_role', relation);
        execute format('alter table public.%I enable row level security', relation);
        execute format('create policy bl_read_own on public.%I for select to authenticated using ((select auth.uid()) = %I)',
            relation, owner_column);
        execute format('grant select on table public.%I to service_role', relation);
    end loop;
end;
$rls$;

grant select (id, display_name, created_at, updated_at) on public.profiles to authenticated;
grant select on public.player_wallets, public.owned_skins, public.player_progress,
    public.player_records, public.sync_history to authenticated;
grant select (id, user_id, event_kind, earned_delta, purchased_delta, debt_delta, created_at)
    on public.crystal_transactions to authenticated;
grant select (user_id, product_id, crystals, state, verified_at, consumed_at, refunded_at)
    on public.purchase_receipts to authenticated;
revoke all on sequence public.crystal_transactions_id_seq from public, anon, authenticated, service_role;

create function bolinha_private.provision_player(p_id uuid)
returns void language plpgsql security definer set search_path = '' as $$
begin
    insert into public.profiles (id) values (p_id) on conflict (id) do nothing;
    insert into public.player_wallets (user_id) values (p_id) on conflict (user_id) do nothing;
    insert into public.owned_skins (user_id, skin_id, source)
        values (p_id, 'blue', 'default') on conflict (user_id, skin_id) do nothing;
    insert into public.player_progress (user_id) values (p_id) on conflict (user_id) do nothing;
    insert into public.player_records (user_id) values (p_id) on conflict (user_id) do nothing;
end;
$$;

create function bolinha_private.on_auth_user_insert()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
    perform bolinha_private.provision_player(new.id);
    return new;
end;
$$;

revoke all on function bolinha_private.provision_player(uuid), bolinha_private.on_auth_user_insert()
    from public, anon, authenticated, service_role;
create trigger bl_auth_user_provision
    after insert on auth.users for each row execute function bolinha_private.on_auth_user_insert();

-- Accounts already present in Supabase Auth are initialized, independent of SQLite.
select bolinha_private.provision_player(id) from auth.users;

create function public.bl_set_display_name(p_user_id uuid, p_display_name text)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
    update public.profiles set display_name = pg_catalog.btrim(p_display_name), updated_at = now()
        where id = p_user_id;
    return found;
end;
$$;

create function public.bl_bind_legacy_account(p_user_id uuid, p_legacy_id text)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
    if p_legacy_id is null or p_legacy_id !~ '^[a-f0-9]{32}$' then
        raise exception 'invalid_legacy_account' using errcode = '22023';
    end if;
    update public.profiles set legacy_account_id = p_legacy_id, updated_at = now()
        where id = p_user_id and (legacy_account_id is null or legacy_account_id = p_legacy_id);
    return found;
end;
$$;

create function public.bl_link_installation(p_user_id uuid, p_installation_sha256 text)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
    if p_user_id is null or p_installation_sha256 is null or p_installation_sha256 !~ '^[a-f0-9]{64}$' then
        raise exception 'invalid_installation' using errcode = '22023';
    end if;
    insert into bolinha_private.installation_links (installation_sha256, user_id)
        values (p_installation_sha256, p_user_id) on conflict (installation_sha256) do nothing;
    return exists (select 1 from bolinha_private.installation_links
        where installation_sha256 = p_installation_sha256 and user_id = p_user_id);
end;
$$;

create function public.bl_award_crystals(p_user_id uuid, p_source text, p_event_ref text, p_amount bigint)
returns text language plpgsql security definer set search_path = '' as $$
declare
    claim_key bytea;
    existing_claim bolinha_private.reward_claims%rowtype;
begin
    if p_source is null or p_source not in ('run', 'stage', 'boss', 'challenge', 'achievement', 'daily', 'milestone', 'admob')
        or p_event_ref is null or p_event_ref !~ '^[a-zA-Z0-9_.:-]{1,160}$'
        or p_amount is null or p_amount not between 1 and 1000000000
        or (p_source = 'admob' and p_amount <> 10) then
        raise exception 'invalid_reward' using errcode = '22023';
    end if;
    perform 1 from public.player_wallets where user_id = p_user_id for update;
    if not found then
        raise exception 'wallet_not_found' using errcode = '23503';
    end if;

    claim_key := pg_catalog.sha256(pg_catalog.convert_to(
        case when p_source = 'admob' then 'admob:' || p_event_ref
             else p_user_id::text || ':' || p_source || ':' || p_event_ref end, 'UTF8'));
    insert into bolinha_private.reward_claims (event_digest, user_id, amount)
        values (claim_key, p_user_id, p_amount) on conflict (event_digest) do nothing;
    if not found then
        select * into strict existing_claim from bolinha_private.reward_claims where event_digest = claim_key;
        return case when existing_claim.user_id = p_user_id and existing_claim.amount = p_amount
            then 'already_credited' else 'conflict' end;
    end if;

    update public.player_wallets set earned_crystals = earned_crystals + p_amount, updated_at = now()
        where user_id = p_user_id;
    insert into public.crystal_transactions (user_id, event_kind, event_ref, earned_delta, purchased_delta, debt_delta)
        values (p_user_id, 'reward', p_source || ':' || p_event_ref, p_amount, 0, 0);
    return 'credited';
end;
$$;

create function bolinha_private.google_sku_amount(p_product_id text)
returns bigint language sql immutable set search_path = '' as $$
    select case p_product_id when 'coins_500' then 500 when 'coins_1500' then 1500
        when 'coins_3500' then 3500 when 'coins_7500' then 7500 end;
$$;

create function public.bl_credit_google_purchase(p_user_id uuid, p_installation_sha256 text,
    p_product_id text, p_token_sha256 text)
returns text language plpgsql security definer set search_path = '' as $$
declare
    amount bigint := bolinha_private.google_sku_amount(p_product_id);
    receipt public.purchase_receipts%rowtype;
    new_receipt boolean;
    debt_offset bigint;
begin
    if amount is null or p_token_sha256 is null or p_token_sha256 !~ '^[a-f0-9]{64}$' then
        raise exception 'invalid_purchase' using errcode = '22023';
    end if;
    if not exists (select 1 from bolinha_private.installation_links
        where installation_sha256 = p_installation_sha256 and user_id = p_user_id) then
        return 'not_linked';
    end if;

    insert into public.purchase_receipts (token_sha256, user_id, product_id, crystals, state, verified_at)
        values (p_token_sha256, p_user_id, p_product_id, amount, 'verified', now())
        on conflict (token_sha256) do nothing;
    new_receipt := found;
    if not new_receipt then
        select * into strict receipt from public.purchase_receipts
            where token_sha256 = p_token_sha256 for update;
        if receipt.state = 'refunded' then return 'refunded'; end if;
        if receipt.user_id is distinct from p_user_id or receipt.product_id is distinct from p_product_id then
            return 'conflict';
        end if;
        return 'already_credited';
    end if;

    select least(purchase_debt, amount) into strict debt_offset
        from public.player_wallets where user_id = p_user_id for update;
    update public.player_wallets set purchased_crystals = purchased_crystals + amount - debt_offset,
        purchase_debt = purchase_debt - debt_offset, billing_total = billing_total + amount,
        billing_revision = billing_revision + 1, updated_at = now() where user_id = p_user_id;
    insert into public.crystal_transactions (user_id, event_kind, event_ref, earned_delta, purchased_delta, debt_delta)
        values (p_user_id, 'play_purchase', p_token_sha256, 0, amount - debt_offset, -debt_offset);
    return 'credited';
end;
$$;

create function public.bl_mark_google_consumed(p_token_sha256 text)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
    update public.purchase_receipts set state = 'consumed', consumed_at = coalesce(consumed_at, now())
        where token_sha256 = p_token_sha256 and state in ('verified', 'consumed');
    return found;
end;
$$;

create function public.bl_refund_google_purchase(p_token_sha256 text)
returns boolean language plpgsql security definer set search_path = '' as $$
declare
    receipt public.purchase_receipts%rowtype;
    current_wallet public.player_wallets%rowtype;
    purchased_offset bigint;
    earned_offset bigint;
    missing_amount bigint;
begin
    if p_token_sha256 is null or p_token_sha256 !~ '^[a-f0-9]{64}$' then
        raise exception 'invalid_purchase' using errcode = '22023';
    end if;

    insert into public.purchase_receipts (token_sha256, state, refunded_at)
        values (p_token_sha256, 'refunded', now()) on conflict (token_sha256) do nothing;
    if found then return true; end if;
    select * into strict receipt from public.purchase_receipts where token_sha256 = p_token_sha256 for update;
    if receipt.state = 'refunded' then return false; end if;

    update public.purchase_receipts set state = 'refunded', refunded_at = now()
        where token_sha256 = p_token_sha256;
    if receipt.user_id is null then return true; end if;

    select * into strict current_wallet from public.player_wallets where user_id = receipt.user_id for update;
    purchased_offset := least(current_wallet.purchased_crystals, receipt.crystals);
    earned_offset := least(current_wallet.earned_crystals, receipt.crystals - purchased_offset);
    missing_amount := receipt.crystals - purchased_offset - earned_offset;
    update public.player_wallets set earned_crystals = earned_crystals - earned_offset,
        purchased_crystals = purchased_crystals - purchased_offset, purchase_debt = purchase_debt + missing_amount,
        billing_total = billing_total - receipt.crystals, billing_revision = billing_revision + 1,
        updated_at = now() where user_id = receipt.user_id;
    insert into public.crystal_transactions (user_id, event_kind, event_ref, earned_delta, purchased_delta, debt_delta)
        values (receipt.user_id, 'play_refund', p_token_sha256, -earned_offset, -purchased_offset, missing_amount);
    return true;
end;
$$;

create function public.bl_grant_skin(p_user_id uuid, p_skin_id text, p_source text)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
    if p_source is null or p_source not in ('progression', 'legacy', 'reward') then
        raise exception 'invalid_skin_grant' using errcode = '22023';
    end if;
    insert into public.owned_skins (user_id, skin_id, source)
        values (p_user_id, p_skin_id, p_source) on conflict (user_id, skin_id) do nothing;
    return found;
end;
$$;

create function bolinha_private.skin_price(p_skin_id text)
returns bigint language sql immutable set search_path = '' as $$
    select case
        when p_skin_id in ('red','green','yellow','earth','mint','berry','sunny') then 150
        when p_skin_id in ('fire','ice','lightning','ninja','ghost') then 500
        when p_skin_id in ('robot','pirate','clown','galaxy','rainbow','diamond') then 1500
        when p_skin_id in ('gold','neon','king','legendary') then 5000
    end;
$$;

create function public.bl_buy_skin(p_user_id uuid, p_skin_id text)
returns text language plpgsql security definer set search_path = '' as $$
declare
    price bigint := bolinha_private.skin_price(p_skin_id);
    current_wallet public.player_wallets%rowtype;
    earned_payment bigint;
begin
    if price is null then return 'not_for_sale'; end if;
    select * into strict current_wallet from public.player_wallets where user_id = p_user_id for update;
    if exists (select 1 from public.owned_skins where user_id = p_user_id and skin_id = p_skin_id) then
        return 'already_owned';
    end if;
    if current_wallet.earned_crystals + current_wallet.purchased_crystals < price then
        return 'insufficient_funds';
    end if;
    insert into public.owned_skins (user_id, skin_id, source)
        values (p_user_id, p_skin_id, 'purchase') on conflict (user_id, skin_id) do nothing;
    if not found then return 'already_owned'; end if;

    earned_payment := least(current_wallet.earned_crystals, price);
    update public.player_wallets set earned_crystals = earned_crystals - earned_payment,
        purchased_crystals = purchased_crystals - (price - earned_payment),
        updated_at = now() where user_id = p_user_id;
    insert into public.crystal_transactions (user_id, event_kind, event_ref, earned_delta, purchased_delta, debt_delta)
        values (p_user_id, 'skin_purchase', p_skin_id, -earned_payment, -(price - earned_payment), 0);
    return 'purchased';
end;
$$;

create function public.bl_record_best(p_user_id uuid, p_best_score bigint, p_progression_score bigint)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
    if p_best_score is null or p_progression_score is null or p_best_score not between 0 and 9007199254740991
        or p_progression_score not between 0 and p_best_score then
        raise exception 'invalid_score' using errcode = '22023';
    end if;
    update public.player_records set best_score = greatest(best_score, p_best_score),
        progression_score = greatest(progression_score, p_progression_score), updated_at = now()
        where user_id = p_user_id and (best_score < p_best_score or progression_score < p_progression_score);
    return found;
end;
$$;

create function bolinha_private.validate_save(p_save text)
returns void language plpgsql set search_path = '' as $$
declare
    parsed jsonb;
    section record;
    allowed text[];
    number_version numeric;
begin
    if p_save is null or pg_catalog.octet_length(p_save) not between 1 and 262144 then
        raise exception 'invalid_save' using errcode = '22023';
    end if;
    parsed := p_save::jsonb;
    if jsonb_typeof(parsed) is distinct from 'object'
        or jsonb_typeof(parsed #> '{profile,version}') is distinct from 'number' then
        raise exception 'invalid_save' using errcode = '22023';
    end if;
    number_version := (parsed #>> '{profile,version}')::numeric;
    if number_version not between 1 and 9007199254740991 or number_version <> trunc(number_version) then
        raise exception 'invalid_save_version' using errcode = '22023';
    end if;

    for section in select key, value from pg_catalog.jsonb_each(parsed)
    loop
        allowed := case section.key
            when 'profile' then array['version']
            when 'progress' then array['best_score','score_without_bonus','skin','unlocked']
            when 'difficulty' then array['attempts']
            when 'wallet' then array['crystals','settled_round','pending_round','pending_crystals']
            when 'settings' then array['sound','music_enabled','sfx_enabled','music_volume','sfx_volume',
                'vibration','quality','language','show_all_languages']
            when 'campaign' then array['stars','reward_claims']
            when 'rewards' then array['achievements','claimed','daily_day']
            when 'boosters' then array['inventory','selected','used','claims']
            when 'collection' then array['favorites','crystals_collected','supreme_selection']
            when 'ad_rewards' then array['skin_count','coins_next_at','coins_last_at','transactions']
            when 'challenges' then array['stats','claims','aura','flawless_stages','speed_clears']
            when 'bosses' then array['results','flawless','swift']
            when 'billing' then array['revision','total','debt','local_receipts']
        end;
        if allowed is null or jsonb_typeof(section.value) <> 'object' then
            raise exception 'invalid_save_section' using errcode = '22023';
        end if;
        if exists (select 1 from pg_catalog.jsonb_object_keys(section.value) as field(key)
            where not (field.key = any(allowed))) then
            raise exception 'invalid_save_field' using errcode = '22023';
        end if;
    end loop;

    if parsed #> '{billing,local_receipts}' is not null then
        if jsonb_typeof(parsed #> '{billing,local_receipts}') <> 'object' then
            raise exception 'invalid_save_receipts' using errcode = '22023';
        end if;
        if exists (select 1 from pg_catalog.jsonb_each_text(parsed #> '{billing,local_receipts}') as receipt(key, value)
            where receipt.key !~ '^[a-f0-9]{64}$' or bolinha_private.google_sku_amount(receipt.value) is null) then
            raise exception 'invalid_save_receipts' using errcode = '22023';
        end if;
    end if;

    if (
        with recursive nodes(field, value, depth) as (
            select root.key, root.value, 0 from pg_catalog.jsonb_each(parsed) as root
            union all
            select child.field, child.value, nodes.depth + 1
                from nodes cross join lateral (
                    select member.key, member.value from pg_catalog.jsonb_each(
                        case when jsonb_typeof(nodes.value) = 'object' then nodes.value else '{}'::jsonb end) as member
                    union all
                    select null::text, element.value from pg_catalog.jsonb_array_elements(
                        case when jsonb_typeof(nodes.value) = 'array' then nodes.value else '[]'::jsonb end) as element
                ) as child(field, value)
                where nodes.depth <= 9
        )
        select count(*) > 12000 or coalesce(bool_or(
            depth > 9 or char_length(field) > 128 or field in ('__proto__','prototype','constructor')
            or case jsonb_typeof(value)
                when 'number' then abs((value #>> '{}')::numeric) > 9007199254740991
                when 'string' then char_length(value #>> '{}') > 1024
                when 'array' then pg_catalog.jsonb_array_length(value) > 10000
                else false end
        ), false) from nodes
    ) then
        raise exception 'save_structure_exceeds_limits' using errcode = '22023';
    end if;
exception when invalid_text_representation or numeric_value_out_of_range then
    raise exception 'invalid_save_json' using errcode = '22023';
end;
$$;

create function public.bl_save_progress(p_user_id uuid, p_expected_version bigint, p_save text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
    current_progress public.player_progress%rowtype;
    next_version bigint;
begin
    if p_expected_version is null or p_expected_version not between 0 and 9007199254740991 then
        raise exception 'invalid_sync_version' using errcode = '22023';
    end if;
    perform bolinha_private.validate_save(p_save);
    select * into strict current_progress from public.player_progress where user_id = p_user_id for update;
    if current_progress.version <> p_expected_version then
        return jsonb_build_object('error', 'save_conflict', 'version', current_progress.version);
    end if;
    if current_progress.save collate "C" = p_save collate "C" then
        return jsonb_build_object('version', current_progress.version);
    end if;
    if current_progress.version = 9007199254740991 then
        return jsonb_build_object('error', 'save_conflict', 'version', current_progress.version);
    end if;

    next_version := current_progress.version + 1;
    update public.player_progress set version = next_version, save = p_save, updated_at = now() where user_id = p_user_id;
    insert into public.sync_history (user_id, version, previous_version, save_sha256, origin)
        values (p_user_id, next_version, current_progress.version,
            pg_catalog.sha256(pg_catalog.convert_to(p_save, 'UTF8')), 'sync');
    return jsonb_build_object('version', next_version);
end;
$$;

create function public.bl_import_legacy_progress(p_user_id uuid, p_legacy_id text, p_version bigint, p_save text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
    current_progress public.player_progress%rowtype;
begin
    if p_version is null or p_version not between 1 and 9007199254740991
        or not exists (select 1 from public.profiles where id = p_user_id and legacy_account_id = p_legacy_id) then
        raise exception 'invalid_legacy_profile' using errcode = '22023';
    end if;
    perform bolinha_private.validate_save(p_save);
    select * into strict current_progress from public.player_progress where user_id = p_user_id for update;
    if current_progress.version = p_version and current_progress.save collate "C" = p_save collate "C" then
        return jsonb_build_object('version', p_version);
    end if;
    if current_progress.version > 0 then
        return jsonb_build_object('error', 'save_conflict', 'version', current_progress.version);
    end if;
    update public.player_progress set version = p_version, save = p_save, updated_at = now() where user_id = p_user_id;
    insert into public.sync_history (user_id, version, previous_version, save_sha256, origin)
        values (p_user_id, p_version, 0, pg_catalog.sha256(pg_catalog.convert_to(p_save, 'UTF8')), 'legacy');
    return jsonb_build_object('version', p_version);
end;
$$;

revoke all on all functions in schema bolinha_private from public, anon, authenticated, service_role;

revoke all on function
    public.bl_set_display_name(uuid,text),
    public.bl_bind_legacy_account(uuid,text),
    public.bl_link_installation(uuid,text),
    public.bl_award_crystals(uuid,text,text,bigint),
    public.bl_credit_google_purchase(uuid,text,text,text),
    public.bl_mark_google_consumed(text),
    public.bl_refund_google_purchase(text),
    public.bl_grant_skin(uuid,text,text),
    public.bl_buy_skin(uuid,text),
    public.bl_record_best(uuid,bigint,bigint),
    public.bl_save_progress(uuid,bigint,text),
    public.bl_import_legacy_progress(uuid,text,bigint,text)
    from public, anon, authenticated, service_role;

grant execute on function
    public.bl_set_display_name(uuid,text),
    public.bl_bind_legacy_account(uuid,text),
    public.bl_link_installation(uuid,text),
    public.bl_award_crystals(uuid,text,text,bigint),
    public.bl_credit_google_purchase(uuid,text,text,text),
    public.bl_mark_google_consumed(text),
    public.bl_refund_google_purchase(text),
    public.bl_grant_skin(uuid,text,text),
    public.bl_buy_skin(uuid,text),
    public.bl_record_best(uuid,bigint,bigint),
    public.bl_save_progress(uuid,bigint,text),
    public.bl_import_legacy_progress(uuid,text,bigint,text)
    to service_role;

commit;
