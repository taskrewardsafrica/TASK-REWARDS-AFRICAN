-- Tighten financial authority and prevent campaign owners from self-publishing.
create or replace function private.is_finance_staff()
returns boolean language sql stable security definer set search_path = ''
as $$
  select exists (select 1 from public.user_roles ur
    where ur.user_id=(select auth.uid())
      and ur.role in ('finance_manager'::public.account_role,'admin'::public.account_role,'super_admin'::public.account_role));
$$;
revoke all on function private.is_finance_staff() from public, anon;
grant execute on function private.is_finance_staff() to authenticated;

create or replace function public.resolve_withdrawal(p_withdrawal_id uuid,p_decision text,p_provider_reference text default null)
returns void language plpgsql security definer set search_path = ''
as $$
declare v_row public.withdrawal_requests%rowtype;
begin
  if auth.uid() is null or not (select private.is_finance_staff()) then raise exception 'Finance staff authorization required'; end if;
  if p_decision not in ('paid','rejected') then raise exception 'Decision must be paid or rejected'; end if;
  select * into v_row from public.withdrawal_requests where id=p_withdrawal_id for update;
  if not found then raise exception 'Withdrawal not found'; end if;
  if v_row.status not in ('requested','under_review','approved','processing') then raise exception 'Withdrawal is not in a resolvable state'; end if;
  if p_decision='paid' then
    if coalesce(trim(p_provider_reference),'')='' then raise exception 'Provider reference is required to mark payout paid'; end if;
    update public.wallets set pending_balance=greatest(0,pending_balance-v_row.amount),updated_at=now() where user_id=v_row.user_id and currency=v_row.currency;
    update public.withdrawal_requests set status='paid',provider_reference=p_provider_reference,processed_at=now() where id=p_withdrawal_id;
    insert into public.ledger_entries(user_id,entry_type,amount,currency,reference_type,reference_id,description)
      values(v_row.user_id,'withdrawal_paid',v_row.net_amount,v_row.currency,'withdrawal',v_row.id,'Withdrawal marked paid by authorized finance staff');
  else
    update public.wallets set available_balance=available_balance+v_row.amount,pending_balance=greatest(0,pending_balance-v_row.amount),updated_at=now() where user_id=v_row.user_id and currency=v_row.currency;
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

drop policy if exists "campaign owner updates own draft campaigns" on public.campaigns;
create policy "campaign owner updates own non-live campaigns" on public.campaigns
for update to authenticated
using (owner_id=(select auth.uid()) and status in ('draft'::public.campaign_status,'pending_funding'::public.campaign_status,'paused'::public.campaign_status))
with check (owner_id=(select auth.uid()) and status in ('draft'::public.campaign_status,'pending_funding'::public.campaign_status,'paused'::public.campaign_status));

drop policy if exists "task owners update own tasks" on public.tasks;
create policy "task owners update draft tasks" on public.tasks
for update to authenticated
using (status in ('draft'::public.task_status,'paused'::public.task_status)
  and (created_by=(select auth.uid()) or exists(select 1 from public.campaigns c where c.id=tasks.campaign_id and c.owner_id=(select auth.uid()))))
with check (status in ('draft'::public.task_status,'paused'::public.task_status)
  and (created_by=(select auth.uid()) or exists(select 1 from public.campaigns c where c.id=tasks.campaign_id and c.owner_id=(select auth.uid()))));
