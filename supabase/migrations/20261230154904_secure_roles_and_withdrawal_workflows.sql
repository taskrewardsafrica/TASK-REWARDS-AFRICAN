-- Additive security and wallet workflow migration.
-- Applied to the existing Supabase production database on 2026-12-30.
create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated;

create or replace function private.has_staff_role()
returns boolean language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.user_roles ur
    where ur.user_id = (select auth.uid())
      and ur.role in ('task_reviewer'::public.account_role,'finance_manager'::public.account_role,'admin'::public.account_role,'super_admin'::public.account_role)
  );
$$;
revoke all on function private.has_staff_role() from public, anon;
grant execute on function private.has_staff_role() to authenticated;

create policy "users read own role or staff read roles" on public.user_roles
for select to authenticated using (user_id = (select auth.uid()) or (select private.has_staff_role()));

create policy "funding payer or campaign owner reads funding" on public.campaign_funding
for select to authenticated using (
  payer_id = (select auth.uid())
  or exists (select 1 from public.campaigns c where c.id = campaign_funding.campaign_id and c.owner_id = (select auth.uid()))
  or (select private.has_staff_role())
);

create policy "staff read audit logs" on public.audit_logs
for select to authenticated using ((select private.has_staff_role()));

create policy "campaign owner creates campaigns" on public.campaigns
for insert to authenticated with check (
  owner_id = (select auth.uid())
  and exists (select 1 from public.user_roles ur where ur.user_id = (select auth.uid())
    and ur.role in ('campaign_owner'::public.account_role,'admin'::public.account_role,'super_admin'::public.account_role))
);

create policy "campaign owner updates own draft campaigns" on public.campaigns
for update to authenticated
using (owner_id = (select auth.uid()) and status in ('draft'::public.campaign_status,'pending_funding'::public.campaign_status,'paused'::public.campaign_status))
with check (owner_id = (select auth.uid()));

create policy "campaign owners create tasks" on public.tasks
for insert to authenticated with check (
  created_by = (select auth.uid())
  and (campaign_id is null or exists (select 1 from public.campaigns c where c.id = tasks.campaign_id and c.owner_id = (select auth.uid())))
);

create policy "task owners update own tasks" on public.tasks
for update to authenticated
using (created_by = (select auth.uid()) or exists (select 1 from public.campaigns c where c.id = tasks.campaign_id and c.owner_id = (select auth.uid())))
with check (created_by = (select auth.uid()) or exists (select 1 from public.campaigns c where c.id = tasks.campaign_id and c.owner_id = (select auth.uid())));

create or replace function public.request_withdrawal(p_amount numeric,p_method text,p_destination jsonb,p_provider_fee numeric default 0)
returns uuid language plpgsql security definer set search_path = ''
as $$
declare
  v_user uuid := auth.uid();
  v_wallet public.wallets%rowtype;
  v_platform_percent numeric;
  v_platform_fee numeric;
  v_net numeric;
  v_id uuid;
begin
  if v_user is null then raise exception 'Authentication required'; end if;
  if p_amount is null or p_amount < 2 then raise exception 'Minimum withdrawal is USD 2'; end if;
  if p_provider_fee is null or p_provider_fee < 0 then raise exception 'Invalid provider fee'; end if;
  if p_method not in ('mobile_money','airtel_money','bank_transfer','international') then raise exception 'Unsupported payout method'; end if;
  if p_destination is null or p_destination = '{}'::jsonb then raise exception 'Payout destination is required'; end if;
  select * into v_wallet from public.wallets where user_id = v_user and currency = 'USD' for update;
  if not found then raise exception 'Wallet not found'; end if;
  if v_wallet.available_balance < p_amount then raise exception 'Insufficient available balance'; end if;
  select withdrawal_percent into v_platform_percent from public.commission_settings where id = 1;
  v_platform_percent := coalesce(v_platform_percent,2);
  v_platform_fee := round(p_amount * v_platform_percent / 100,2);
  if p_amount - v_platform_fee - p_provider_fee <= 0 then raise exception 'Fees exceed withdrawal amount'; end if;
  v_net := p_amount - v_platform_fee - p_provider_fee;
  update public.wallets set available_balance = available_balance - p_amount,pending_balance = pending_balance + p_amount,updated_at = now()
  where user_id = v_user and currency = 'USD';
  insert into public.withdrawal_requests(user_id,amount,platform_fee,provider_fee,net_amount,currency,method,destination,status)
  values (v_user,p_amount,v_platform_fee,p_provider_fee,v_net,'USD',p_method,p_destination,'requested') returning id into v_id;
  insert into public.ledger_entries(user_id,entry_type,amount,currency,reference_type,reference_id,description)
  values (v_user,'withdrawal_hold',p_amount,'USD','withdrawal',v_id,'Withdrawal amount reserved pending review and payout');
  return v_id;
end;
$$;
revoke all on function public.request_withdrawal(numeric,text,jsonb,numeric) from public, anon;
grant execute on function public.request_withdrawal(numeric,text,jsonb,numeric) to authenticated;

create or replace function public.resolve_withdrawal(p_withdrawal_id uuid,p_decision text,p_provider_reference text default null)
returns void language plpgsql security definer set search_path = ''
as $$
declare v_row public.withdrawal_requests%rowtype;
begin
  if auth.uid() is null or not (select private.has_staff_role()) then raise exception 'Staff authorization required'; end if;
  if p_decision not in ('paid','rejected') then raise exception 'Decision must be paid or rejected'; end if;
  select * into v_row from public.withdrawal_requests where id = p_withdrawal_id for update;
  if not found then raise exception 'Withdrawal not found'; end if;
  if v_row.status not in ('requested','under_review','approved','processing') then raise exception 'Withdrawal is not in a resolvable state'; end if;
  if p_decision = 'paid' then
    if coalesce(trim(p_provider_reference),'') = '' then raise exception 'Provider reference is required to mark payout paid'; end if;
    update public.wallets set pending_balance = greatest(0,pending_balance-v_row.amount),updated_at=now()
    where user_id=v_row.user_id and currency=v_row.currency;
    update public.withdrawal_requests set status='paid',provider_reference=p_provider_reference,processed_at=now() where id=p_withdrawal_id;
    insert into public.ledger_entries(user_id,entry_type,amount,currency,reference_type,reference_id,description)
    values(v_row.user_id,'withdrawal_paid',v_row.net_amount,v_row.currency,'withdrawal',v_row.id,'Withdrawal marked paid by authorized finance staff');
  else
    update public.wallets set available_balance=available_balance+v_row.amount,pending_balance=greatest(0,pending_balance-v_row.amount),updated_at=now()
    where user_id=v_row.user_id and currency=v_row.currency;
    update public.withdrawal_requests set status='rejected',processed_at=now() where id=p_withdrawal_id;
    insert into public.ledger_entries(user_id,entry_type,amount,currency,reference_type,reference_id,description)
    values(v_row.user_id,'withdrawal_refund',v_row.amount,v_row.currency,'withdrawal',v_row.id,'Reserved withdrawal balance returned after rejection');
  end if;
  insert into public.audit_logs(actor_id,action,entity_type,entity_id,details)
  values(auth.uid(),'withdrawal_'||p_decision,'withdrawal',v_row.id,jsonb_build_object('provider_reference',p_provider_reference,'net_amount',v_row.net_amount));
end;
$$;
revoke all on function public.resolve_withdrawal(uuid,text,text) from public, anon;
grant execute on function public.resolve_withdrawal(uuid,text,text) to authenticated;

create index if not exists campaign_funding_campaign_idx on public.campaign_funding(campaign_id);
create index if not exists campaign_funding_payer_idx on public.campaign_funding(payer_id);
create index if not exists audit_logs_actor_idx on public.audit_logs(actor_id);
create index if not exists disputes_user_idx on public.disputes(user_id);
create index if not exists disputes_submission_idx on public.disputes(submission_id);
create index if not exists disputes_withdrawal_idx on public.disputes(withdrawal_id);
create index if not exists ledger_campaign_idx on public.ledger_entries(campaign_id);
create index if not exists payments_campaign_idx on public.payment_transactions(campaign_id);
create index if not exists payments_user_idx on public.payment_transactions(user_id);
create index if not exists payments_withdrawal_idx on public.payment_transactions(withdrawal_id);
create index if not exists referrals_referred_idx on public.referrals(referred_user_id);
create index if not exists submissions_reviewer_idx on public.task_submissions(reviewer_id);
create index if not exists tasks_created_by_idx on public.tasks(created_by);
