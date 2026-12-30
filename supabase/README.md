# Supabase backend

Project: `sdmsyboyvbzlfwujbdzd` (eu-west-1).

## Current backend

- Supabase Auth email/password is connected to the public website.
- The database has profiles, roles, wallets, campaigns, tasks, submissions, funding, ledger, withdrawals, payment transactions, commissions, referrals, notifications, disputes and audit logs.
- RLS is enabled on all application tables.
- Staff authorization is checked against `public.user_roles`; role grants must be made by a trusted project administrator, never from the public client.
- `public.request_withdrawal` reserves the requested amount atomically, applies the configured withdrawal commission and creates a ledger hold. Minimum amount is USD 2.
- `public.resolve_withdrawal` is staff-only; a paid decision requires a provider reference. Rejected requests return the reserved balance.

## Money movement safety

Payment collection and payouts are not live yet. No provider credentials, merchant account, webhook verification or country-specific payment integration has been configured. Do not mark a transaction paid unless the payment provider confirms it. Do not expose Supabase secret/service-role keys in browser code.

Supported payout method identifiers currently accepted by the withdrawal request workflow are `mobile_money`, `airtel_money`, `bank_transfer`, and `international`; availability depends on a separately configured, approved provider in each market.

## Roles

Available roles: `user`, `campaign_owner`, `task_reviewer`, `finance_manager`, `admin`, `super_admin`. New accounts receive `user`. Elevating a role requires trusted administrator action in Supabase; users cannot grant roles to themselves.

## Migration sync

The initial baseline migration was applied before GitHub sync and is tracked by a non-destructive marker. For a brand-new environment, restore the approved baseline schema export first; the marker alone is not a schema bootstrap. Later migrations are versioned under `supabase/migrations/`.
